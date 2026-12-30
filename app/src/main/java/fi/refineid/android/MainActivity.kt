// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.diagnostics.BuildDiagnostics
import fi.refineid.android.diagnostics.DevErrorOverlay
import fi.refineid.android.nfc.NfcReaderController
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.diagnosticLine
import fi.refineid.android.ui.MainScreen
import fi.refineid.android.ui.NfcProgressHost
import fi.refineid.android.ui.RefineIdTheme
import fi.refineid.android.ui.ScreenSecurity
import fi.refineid.android.ui.availableForTap
import fi.refineid.android.ui.preferUsb
import fi.refineid.android.usb.ReaderRefreshCause
import fi.refineid.android.usb.UsbReaderController
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

class MainActivity : ComponentActivity() {
    private val activityScope = CoroutineScope(Dispatchers.Main + SupervisorJob())
    private var readerSnapshot by mutableStateOf(UsbReaderSnapshot())

    override fun dump(
        prefix: String,
        fd: java.io.FileDescriptor?,
        writer: java.io.PrintWriter,
        args: Array<out String>?,
    ) {
        if (args?.contains("refineid-nfc") == true) {
            if (BuildConfig.DEBUG && hasWindowFocus()) writer.println(nfcSnapshot.diagnosticLine())
            return
        }
        super.dump(prefix, fd, writer, args)
    }

    private var nfcSnapshot by mutableStateOf(NfcReaderSnapshot())
    private lateinit var readerController: UsbReaderController
    private lateinit var nfcReaderController: NfcReaderController
    private val travel by lazy {
        fi.refineid.android.ui
            .TravelController(readerController, nfcReaderController)
    }
    private val clearTravelOnLock: () -> Unit = { travel.dismiss() }
    private val readerStateListener: (UsbReaderSnapshot) -> Unit = { snapshot ->
        readerSnapshot = snapshot
        travel.readerChanged()
    }
    private val nfcStateListener: (NfcReaderSnapshot) -> Unit = { snapshot ->
        nfcSnapshot = snapshot
        travel.readerChanged()
    }
    private var rappPairingModel: fi.refineid.android.rapp.RappPairingModel? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        AppTrace.activityCreated()
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        ScreenSecurity.configureWindow(window)
        if (!BuildConfig.DEBUG) {
            setRecentsScreenshotEnabled(false)
        }
        window.setHideOverlayWindows(true)
        window.decorView.importantForAutofill =
            View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        window.decorView.importantForContentCapture =
            View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS

        readerController = (application as RefineIdApplication).readerController
        nfcReaderController = (application as RefineIdApplication).nfcReaderController
        readerController.addStateListener(readerStateListener)
        nfcReaderController.addStateListener(nfcStateListener)

        val rappInbox = (application as RefineIdApplication).rappAuthorizationInbox
        val model =
            fi.refineid.android.rapp.RappPairingModel(
                context = this,
                scope = activityScope,
            )
        rappPairingModel = model

        val app = application as RefineIdApplication
        val preparation =
            fi.refineid.android.core.AuthenticationPreparation(
                scope = activityScope,
                backend = LocalAuthenticationPreparationBackend(app),
                pinCache = app.authenticationPinCache,
            )

        setContent {
            RefineIdTheme {
                NfcProgressHost(
                    nfc = nfcReaderController.operationProgress.frames,
                    identity = nfcReaderController.identityProgress,
                    usb = readerController.contactlessProgress,
                    preferUsb = readerSnapshot.preferUsb(nfcSnapshot.availableForTap),
                    showingDocument = travel.passportPercent != null || travel.view != null,
                ) {
                    MainScreen(
                        snapshot = readerSnapshot,
                        travel = travel,
                        authenticationPreparation = preparation,
                        onAuthenticationRejected = app::invalidateAuthentication,
                        onRequestPermission = readerController::requestPermission,
                        onSelectUsbDevice = readerController::selectDevice,
                        onReaderConnect = readerController::connect,
                        browserCardService = readerController,
                        qualifiedCardService = readerController.qualifiedCardService,
                        nfcQualifiedCardService = nfcReaderController.qualifiedCardService,
                        cardManagementService = readerController.cardManagementService,
                        nfcCardManagementService = nfcReaderController.cardManagementService,
                        timestampAuthorityRepository =
                            (application as RefineIdApplication).timestampAuthorityStore,
                        hasNfc = nfcReaderController.hasNfc,
                        nfcSnapshot = nfcSnapshot,
                        onOpenNfcSettings = ::openNfcSettings,
                        onNfcConnect = nfcReaderController::connect,
                        onObservedOrganization = nfcReaderController::openObservedOrganization,
                        onForgetPrimedCard = nfcReaderController::forgetPrimedCard,
                        onDismissNfcActivation = nfcReaderController::dismissActivation,
                        onCancelAwaitingCard = nfcReaderController::cancelAwaitingCard,
                        nfcCardService = nfcReaderController.authenticationCardService,
                        onSignBeginTap = nfcReaderController.tapToSign::begin,
                        onSignEndTap = nfcReaderController.tapToSign::end,
                        pinCache = (application as RefineIdApplication).authenticationPinCache,
                        onPin1Changed = nfcReaderController::forgetPin1,
                        usbSessionGeneration = { readerController.authenticationSessionGeneration },
                        nfcSessionGeneration = { nfcReaderController.sessionGeneration },
                        onUsbPin2RequiresChange = readerController::setPin2RequiresChangeBeforeSigning,
                        onNfcPin2RequiresChange = nfcReaderController::setPin2RequiresChangeBeforeSigning,
                        rappPairingModel = model,
                        rappInbox = rappInbox,
                        remoteCardModel = (application as RefineIdApplication).remoteCardModel,
                        rappRole = (application as RefineIdApplication).rappRole,
                    )
                    DevErrorOverlay()
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        (application as RefineIdApplication).travelLockListeners.add(clearTravelOnLock)
        nfcReaderController.attach(this)
        readerController.refresh(ReaderRefreshCause.APP_FOREGROUND)
        (application as RefineIdApplication).remoteCardModel.refresh()
    }

    override fun onPause() {
        travel.dismiss()
        super.onPause()
    }

    override fun onStop() {
        (application as RefineIdApplication).travelLockListeners.remove(clearTravelOnLock)
        nfcReaderController.detach(this)
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        AppTrace.activityReceivedIntent()
        readerController.refresh(ReaderRefreshCause.ACTIVITY_INTENT)
    }

    override fun onDestroy() {
        AppTrace.activityDestroyed()
        activityScope.cancel()
        nfcReaderController.removeStateListener(nfcStateListener)
        readerController.removeStateListener(readerStateListener)
        super.onDestroy()
    }

    private fun openNfcSettings() {
        try {
            startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
        } catch (_: ActivityNotFoundException) {
            AppTrace.nfcSettingsUnavailable()
        }
    }
}
