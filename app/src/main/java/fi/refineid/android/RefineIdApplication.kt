// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

@file:Suppress("TooGenericExceptionCaught")

package fi.refineid.android

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.widget.Toast
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.NativeContactlessSession
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.docsign.CoreDocuments
import fi.refineid.android.nfc.NfcReaderController
import fi.refineid.android.prime.PrimedCanStore
import fi.refineid.android.rapp.RappCardRead
import fi.refineid.android.rapp.RappCardRoute
import fi.refineid.android.rapp.RappCertificate
import fi.refineid.android.rapp.RappOfferedCard
import fi.refineid.android.settings.TimestampAuthorityStore
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderCardPresenceWatch
import fi.refineid.android.usb.ReaderCardReportWatch
import fi.refineid.android.usb.UsbReaderController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import uniffi.refineid_rapp.RappSigningAvailability
import java.io.File

class RefineIdApplication : Application() {
    internal lateinit var readerController: UsbReaderController
        private set
    internal lateinit var primedCanStore: PrimedCanStore
        private set
    internal lateinit var nfcReaderController: NfcReaderController
        private set
    internal val authenticationPinCache = AuthenticationPinCache()
    internal val authenticationGeneration =
        java.util.concurrent.atomic
            .AtomicInteger()
    internal val authenticationCustodyLock = Any()

    /** Published by whichever thread observed the rejection; readers join it on Main. */
    @Volatile
    internal var authenticationInvalidation: kotlinx.coroutines.Job? = null
        private set
    private val authenticationScope = CoroutineScope(Dispatchers.IO + kotlinx.coroutines.SupervisorJob())

    internal fun retainAuthenticationPin(
        pin: ByteArray,
        retention: Pin1Retention,
        expectedGeneration: Long,
    ): Boolean {
        try {
            synchronized(authenticationCustodyLock) {
                if (authenticationPinCache.generation != expectedGeneration) return false
                return authenticationPinCache.recordVerified(pin.copyOf(), retention, expectedGeneration)
            }
        } finally {
            pin.fill(0)
        }
    }

    /**
     * Forgets the held PIN1 once the card in the USB reader is removed or the
     * reader disconnects (RAPP v26.11.2 section 11 item 2).
     */
    private fun forgetReaderPin1() {
        synchronized(authenticationCustodyLock) {
            authenticationPinCache.clear()
        }
        fi.refineid.android.browser.BrowserSessionStorage
            .clear()
    }

    internal fun invalidateAuthentication() {
        synchronized(authenticationCustodyLock) {
            authenticationGeneration.incrementAndGet()
            authenticationPinCache.clear()
        }
        fi.refineid.android.browser.BrowserSessionStorage
            .clear()
        authenticationInvalidation =
            authenticationScope.launch {
                val nfcCleared = kotlinx.coroutines.CompletableDeferred<Unit>()
                kotlinx.coroutines.withContext(Dispatchers.Main) {
                    nfcReaderController.cancelAuthenticationPreparation { nfcCleared.complete(Unit) }
                    readerController.invalidateAuthenticationSession()
                    rappProxyDispatcher.disconnectClient()
                }
                nfcCleared.await()
            }
    }

    internal lateinit var timestampAuthorityStore: TimestampAuthorityStore
        private set
    internal lateinit var rappAuthorizationInbox: fi.refineid.android.rapp.RappAuthorizationInbox
        private set
    internal lateinit var rappPairCatalog: fi.refineid.android.rapp.RappPairCatalog
        private set
    internal val rappVault by lazy {
        fi.refineid.android.rapp
            .AndroidRappVault(this)
    }
    internal lateinit var rappProxyDispatcher: fi.refineid.android.rapp.RappPhoneProxyDispatcher
        private set
    internal lateinit var remoteCardModel: fi.refineid.android.rapp.RemoteCardModel
        private set

    /** Whether this device serves RAPP as a phone or uses it as a computer; fixed for the process. */
    internal val rappRole by lazy {
        fi.refineid.android.rapp.RappDeviceRole
            .of(this)
    }

    /** Main-thread activities holding an open document, including during a brief screen lock. */
    internal val travelLockListeners = mutableSetOf<() -> Unit>()

    private val travelLockReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context,
                intent: Intent,
            ) {
                if (intent.action == Intent.ACTION_SCREEN_OFF || intent.action == Intent.ACTION_USER_PRESENT) {
                    rappAuthorizationInbox.travelCan.background()
                    travelLockListeners.toList().forEach { it() }
                }
            }
        }

    override fun onCreate() {
        super.onCreate()
        val defaultHandler = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            fi.refineid.android.diagnostics.AppTrace
                .uncaughtException(thread, throwable)
            defaultHandler?.uncaughtException(thread, throwable)
        }
        readerController = UsbReaderController(this, authenticationPinCache::clear)
        // Remove any legacy disk-persisted on-card CA cache from earlier versions.
        File(filesDir, LEGACY_CA_CERTIFICATES_DIRECTORY).deleteRecursively()
        NativeContactlessSession.configureCitizenIssuerCache(noBackupFilesDir)
        val trustedListsDirectory = File(cacheDir, TRUSTED_LISTS_DIRECTORY).apply { mkdirs() }
        authenticationScope.launch {
            try {
                CoreDocuments.refreshTrustedLists(trustedListsDirectory)
            } catch (_: Exception) {
            }
        }
        val primedStore = PrimedCanStore(this)
        primedCanStore = primedStore
        try {
            primedStore.read()?.let { storedCan ->
                fi.refineid.android.core.CanSessionStore
                    .remember(String(storedCan, Charsets.US_ASCII))
                storedCan.fill(0)
            }
        } catch (_: Exception) {
        }
        nfcReaderController =
            NfcReaderController(
                context = this,
                primedCanStore = primedStore,
                pinCache = authenticationPinCache,
            )
        timestampAuthorityStore = TimestampAuthorityStore(this)
        rappAuthorizationInbox =
            fi.refineid.android.rapp
                .RappAuthorizationInbox(this) { reserved ->
                    nfcReaderController.reserveForRemoteTravel(reserved)
                    readerController.remoteTravelReserved = reserved
                }
        // A complete lock/unlock can occur between session checks without pausing the activity.
        // The application owns this receiver for its lifetime, just like the authorization inbox.
        registerReceiver(
            travelLockReceiver,
            IntentFilter(Intent.ACTION_SCREEN_OFF).apply { addAction(Intent.ACTION_USER_PRESENT) },
            Context.RECEIVER_NOT_EXPORTED,
        )
        registerActivityLifecycleCallbacks(
            object : ActivityLifecycleCallbacks {
                private var resumedActivities = 0

                override fun onActivityResumed(activity: android.app.Activity) {
                    resumedActivities++
                    rappAuthorizationInbox.updateForeground(resumedActivities > 0)
                }

                override fun onActivityPaused(activity: android.app.Activity) {
                    resumedActivities = (resumedActivities - 1).coerceAtLeast(0)
                    rappAuthorizationInbox.updateForeground(resumedActivities > 0)
                }

                override fun onActivityCreated(
                    activity: android.app.Activity,
                    savedInstanceState: android.os.Bundle?,
                ) {
                    // Unused lifecycle event.
                }

                override fun onActivityStarted(activity: android.app.Activity) {
                    // Unused lifecycle event.
                }

                override fun onActivityStopped(activity: android.app.Activity) {
                    // Unused lifecycle event.
                }

                override fun onActivitySaveInstanceState(
                    activity: android.app.Activity,
                    outState: android.os.Bundle,
                ) {
                    // Unused lifecycle event.
                }

                override fun onActivityDestroyed(activity: android.app.Activity) {
                    // Unused lifecycle event.
                }
            },
        )
        rappPairCatalog =
            fi.refineid.android.rapp
                .RappPairCatalog(this)
        fi.refineid.android.rapp.RappStoredPairs
            .cleanAtStartup(rappPairCatalog, rappVault)
        remoteCardModel =
            fi.refineid.android.rapp.RemoteCardModel(
                context = this,
                scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Default),
                vault = rappVault,
                catalog = rappPairCatalog,
                suggestUpdate = { Toast.makeText(this, R.string.remote_check_updates, Toast.LENGTH_LONG).show() },
            )
        val readerCardPresence = ReaderCardPresenceWatch()
        readerController.addStateListener { snapshot ->
            if (snapshot.cardPresence == CardPresence.PRESENT) nfcReaderController.pinPresence.usbPresent(true)
            if (readerCardPresence.presenceEnded(snapshot)) {
                forgetReaderPin1()
                nfcReaderController.pinPresence.usbPresent(false)
            }
        }
        readerController.start()
        rappProxyDispatcher = createRappProxyDispatcher(primedStore)
        // Either reader's card arriving or leaving, and the USB reader's
        // attachment or detachment, are reported on the open RAPP session
        // (RAPP v26.11.2 section 8.4 item 1).
        val reports = ReaderCardReportWatch()
        readerController.addStateListener { snapshot ->
            if (reports.shouldReport(snapshot, readerController.authenticationSessionGeneration)) {
                rappProxyDispatcher.cardChanged()
            }
            // A route change withdraws first so its status still precedes rejection.
            rappAuthorizationInbox.travelCan.checkAccess()
        }
        nfcReaderController.addStateListener { rappProxyDispatcher.cardChanged() }
        startRappProxyListening()
    }

    /** Whether a card is ready on the USB reader or on NFC; primed material alone is not a card. */
    private fun isAnyCardReady(): Boolean = readerController.isCardReady || nfcReaderController.isCardReady

    internal fun startRappProxyListening() {
        // The Remote Access switch is the phone's; a computer has none.
        val serving =
            fi.refineid.android.rapp
                .RappSettings(this)
                .isCardRemoteAccessEnabled
        // Only a phone with NFC serves; a tablet is a computer and uses its
        // pairing as one.
        val served =
            fi.refineid.android.rapp.RappStoredPairs
                .served(rappPairCatalog, rappVault)
        val roles = served.map { it.pairing.role }.toSet()
        served.forEach { it.record.close() }
        when (rappRole) {
            fi.refineid.android.rapp.RappDeviceRole.CUSTODIAN -> {
                if (serving && uniffi.refineid_rapp.RappEndpointRole.PROXY in roles) {
                    rappProxyDispatcher.startListening(rappVault)
                }
            }

            fi.refineid.android.rapp.RappDeviceRole.REQUESTER -> {
                if (uniffi.refineid_rapp.RappEndpointRole.REQUESTER in roles) {
                    remoteCardModel.refresh()
                }
            }
        }
    }

    override fun onTerminate() {
        unregisterReceiver(travelLockReceiver)
        rappProxyDispatcher.close()
        nfcReaderController.stop()
        readerController.stop()
        super.onTerminate()
    }

    private fun currentTravel(): TravelAvailability {
        val usb = readerController.snapshot
        val tap = nfcReaderController.snapshot
        val enabled = nfcReaderController.scannerEnabled
        val sameRegistration =
            tap.registrationGeneration == primedCanStore.registrationGeneration &&
                tap.travelRevision == primedCanStore.travelRevision
        if (usb.cardPresence != CardPresence.PRESENT && !sameRegistration) {
            return TravelAvailability(enabled, null)
        }
        return travelAvailability(usb, tap, enabled)
    }

    /** Capture physical continuity before the dispatcher queues any work on the card. */
    private fun captureTravel(source: RappCardRoute): (AuthenticationCardIdentity?) -> Boolean {
        val inserted = if (source is RappCardRoute.Usb) readerController.travelContinuity() else null
        val profile = primedCanStore.travelRevision
        return { identity ->
            val sameProfile =
                identity == null || source is RappCardRoute.Usb || profile == primedCanStore.travelRevision
            sameProfile && inserted?.invoke() != false && currentTravel().permits(identity)
        }
    }

    private fun createRappProxyDispatcher(
        primedStore: PrimedCanStore?,
    ): fi.refineid.android.rapp.RappPhoneProxyDispatcher =
        fi.refineid.android.rapp.RappPhoneProxyDispatcher(
            context = this,
            scope = CoroutineScope(Dispatchers.Default),
            inbox = rappAuthorizationInbox,
            keyguard =
                fi.refineid.android.rapp
                    .AndroidRappKeyguard(this),
            pinCache = authenticationPinCache,
            primedCanStore = primedStore,
            onAuthenticationVerified = ::retainAuthenticationPin,
            capturePin2ChangeRequired = { service ->
                when {
                    service === readerController.qualifiedCardService -> {
                        val generation = readerController.authenticationSessionGeneration
                        val notify: () -> Unit = {
                            readerController.setPin2RequiresChangeBeforeSigning(true, generation)
                        }
                        notify
                    }

                    service === nfcReaderController.qualifiedCardService -> {
                        val generation = nfcReaderController.sessionGeneration
                        val notify: () -> Unit = {
                            nfcReaderController.setPin2RequiresChangeBeforeSigning(true, generation)
                        }
                        notify
                    }

                    else -> {
                        {}
                    }
                }
            },
            offeredCard = { includeSigning -> offeredRappCard(primedStore, includeSigning) },
            cardRoute = {
                if (readerController.snapshot.cardPresence == CardPresence.PRESENT) {
                    RappCardRoute.Usb(readerController.authenticationSessionGeneration, readerController.isCardReady)
                } else {
                    RappCardRoute.Nfc(primedStore?.registrationGeneration ?: 0L)
                }
            },
            cardReader = {
                fi.refineid.android.rapp.RappCardReport
                    .readerOf(readerController.snapshot)
            },
            authCardService = {
                if (readerController.snapshot.cardPresence == CardPresence.PRESENT) {
                    readerController
                } else {
                    nfcReaderController.authenticationCardService
                }
            },
            qualifiedCardService = {
                if (readerController.snapshot.cardPresence == CardPresence.PRESENT) {
                    readerController.qualifiedCardService
                } else {
                    nfcReaderController.qualifiedCardService
                }
            },
            readDeferredSigning = nfcReaderController::readDeferredSigning,
            isCardReady = ::isAnyCardReady,
            currentTravel = ::currentTravel,
            captureTravel = ::captureTravel,
            beginRemoteTap = nfcReaderController::beginRemoteTap,
            awaitCardReady = {
                if (readerController.snapshot.cardPresence == CardPresence.PRESENT) {
                    readerController.awaitCardReady()
                } else if (nfcReaderController.isCardReady) {
                    true
                } else {
                    coroutineScope {
                        val usbWait = async { readerController.awaitCardReady() }
                        val nfcWait = async { nfcReaderController.awaitCardReady() }
                        // Either reader may supply the card; one that gives up
                        // leaves the wait to the other.
                        val usbFirst =
                            select {
                                usbWait.onAwait { true }
                                nfcWait.onAwait { false }
                            }
                        val usbReady = if (usbFirst) usbWait.await() else false
                        if (usbReady) {
                            nfcWait.cancel()
                            true
                        } else {
                            val nfcReady = nfcWait.await()
                            if (nfcReady) {
                                usbWait.cancel()
                                true
                            } else if (usbFirst) {
                                readerController.snapshot.cardPresence == CardPresence.PRESENT &&
                                    readerController.awaitCardReady()
                            } else {
                                usbWait.await()
                            }
                        }
                    }
                }
            },
        )

    /**
     * The card this phone holds for a paired computer (RAPP v26.11.2
     * section 8.4 item 1): a card ready in the USB reader, a card open on NFC,
     * or an NFC card the holder added to the phone and has not removed,
     * named by its authentication certificate. A reader that does not hand
     * the certificate over in time reports no card.
     */
    private suspend fun offeredRappCard(
        primedStore: PrimedCanStore?,
        includeSigning: Boolean,
    ): RappOfferedCard {
        if (readerController.snapshot.cardPresence == CardPresence.PRESENT) {
            if (!readerController.isCardReady) return RappOfferedCard.Absent
            val generation = readerController.authenticationSessionGeneration
            val certificate = RappCardRead.authenticationCertificate(readerController) ?: return RappOfferedCard.Absent
            val evidence = if (includeSigning) readerController.signingEvidence() else null
            if (!readerController.isCardReady || generation != readerController.authenticationSessionGeneration) {
                return RappOfferedCard.Absent
            }
            return RappOfferedCard.Present(
                certificate,
                evidence?.availability ?: RappSigningAvailability.UNAVAILABLE,
                evidence?.qualified?.let(RappCertificate::fromDer),
            )
        }
        val der =
            if (nfcReaderController.isCardReady) {
                nfcReaderController.currentAuthenticationCertificateDer
            } else {
                primedStore?.takeIf { it.isPrimed() }?.readAuthCertificateDer()
            } ?: return RappOfferedCard.Absent
        val certificate = RappCertificate.fromDer(der) ?: return RappOfferedCard.Absent
        if (includeSigning && primedStore != null) {
            synchronized(primedStore) {
                if (der.contentEquals(primedStore.readAuthCertificateDer())) {
                    return RappOfferedCard.Present(
                        certificate,
                        primedStore.signingAvailability,
                        primedStore.readQualifiedCertificateDer()?.let(RappCertificate::fromDer),
                        primedStore.deferredSigningProfile,
                    )
                }
            }
        }
        return RappOfferedCard.Present(certificate, RappSigningAvailability.UNAVAILABLE)
    }

    private companion object {
        const val LEGACY_CA_CERTIFICATES_DIRECTORY = "ca-certificates"
        const val TRUSTED_LISTS_DIRECTORY = "trusted-lists"
    }
}
