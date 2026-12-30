// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

@file:Suppress("LongMethod", "MaxLineLength", "UnusedParameter")

package fi.refineid.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.InputTransformation
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Create
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import fi.refineid.android.BuildConfig
import fi.refineid.android.R
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.AuthenticationPurpose
import fi.refineid.android.core.CanSessionStore
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.QualifiedCardService
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.diagnostics.BuildDiagnostics
import fi.refineid.android.diagnostics.DiagnosticsCollector
import fi.refineid.android.nfc.NfcObservation
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.nfc.SignTapFailure
import fi.refineid.android.rapp.LocalNetworkPermission
import fi.refineid.android.rapp.PairingPhase
import fi.refineid.android.rapp.RappAuthorizationInbox
import fi.refineid.android.rapp.RappCustodianService
import fi.refineid.android.rapp.RappDeviceRole
import fi.refineid.android.rapp.RappPairingCode
import fi.refineid.android.rapp.RappPairingModel
import fi.refineid.android.settings.TimestampAuthorityRepository
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot

/** The screens the grouped home navigates to, one at a time. */
private enum class MainDestination {
    HOME,
    VERIFY,
    SIGN,
    PAIRING,
    REQUESTER_PAIRING,
    CARD_MANAGEMENT,
    DIAGNOSTICS,
}

/** What the tablet does once the local network is granted. */
private enum class RequesterPermissionPending {
    ENABLE,
    RETRY_SEARCH,
}

@Suppress("CyclomaticComplexMethod", "FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun MainScreen(
    snapshot: UsbReaderSnapshot,
    travel: TravelController? = null,
    authenticationPreparation: fi.refineid.android.core.AuthenticationPreparation? = null,
    onAuthenticationRejected: (() -> Unit)? = null,
    onRequestPermission: () -> Unit,
    onSelectUsbDevice: (Int) -> Unit = {},
    onReaderConnect: (CanSubmission) -> Unit = {},
    browserCardService: AuthenticationCardService? = null,
    qualifiedCardService: QualifiedCardService? = null,
    nfcQualifiedCardService: QualifiedCardService? = null,
    cardManagementService: fi.refineid.android.core.CardManagementService? = null,
    nfcCardManagementService: fi.refineid.android.core.CardManagementService? = null,
    timestampAuthorityRepository: TimestampAuthorityRepository? = null,
    hasNfc: Boolean = true,
    nfcSnapshot: NfcReaderSnapshot = NfcReaderSnapshot(),
    onOpenNfcSettings: () -> Unit = {},
    onNfcConnect: (CanSubmission?, Pin1Submission?) -> Unit = { _, _ -> },
    onObservedOrganization: (NfcObservation, Pin1Submission) -> Unit = { _, pin -> pin.close() },
    onForgetPrimedCard: () -> Unit = {},
    onDismissNfcActivation: (NfcReaderSnapshot) -> Unit = {},
    onCancelAwaitingCard: () -> Unit = {},
    nfcCardService: AuthenticationCardService? = null,
    onSignBeginTap: (ByteArray?, () -> Unit, (SignTapFailure) -> Unit) -> Unit = { _, _, _ -> },
    onSignEndTap: () -> Unit = {},
    pinCache: AuthenticationPinCache? = null,
    rappPairingModel: RappPairingModel? = null,
    rappInbox: RappAuthorizationInbox? = null,
    remoteCardModel: fi.refineid.android.rapp.RemoteCardModel? = null,
    onPin1Changed: () -> Unit = {},
    usbSessionGeneration: () -> Int = { 0 },
    nfcSessionGeneration: () -> Int = { 0 },
    onUsbPin2RequiresChange: (Boolean, Int?) -> Unit = { _, _ -> },
    onNfcPin2RequiresChange: (Boolean, Int?) -> Unit = { _, _ -> },
    rappRole: RappDeviceRole = RappDeviceRole.CUSTODIAN,
) {
    val preparationState = authenticationPreparation?.state?.collectAsState()?.value
    val preparationActive =
        preparationState != null &&
            preparationState != fi.refineid.android.core.AuthenticationPreparationState.Idle &&
            preparationState != fi.refineid.android.core.AuthenticationPreparationState.Ready
    DisposableEffect(authenticationPreparation) {
        onDispose { authenticationPreparation?.cancel() }
    }

    var userDismissedUsbCanDialog by rememberSaveable { mutableStateOf(false) }
    var isSubmittingUsbCan by remember { mutableStateOf(false) }

    LaunchedEffect(snapshot.cardPresence) {
        if (snapshot.cardPresence != CardPresence.PRESENT) {
            userDismissedUsbCanDialog = false
        }
    }

    LaunchedEffect(snapshot.status) {
        if (snapshot.status != ReaderConnectionStatus.CHECKING) {
            isSubmittingUsbCan = false
        }
    }

    val usbCardReady = snapshot.readyWithCard
    val nfcAvailable = nfcSnapshot.availableForTap
    val preferUsb = snapshot.preferUsb(nfcAvailable)
    val hidePassive = preferUsb || preparationActive || rappInbox?.currentTapPrompt != null || travel?.view != null
    val nfcPercent = travel?.identityProgress?.displayedPercent(hidePassive)
    val identityPercent = travel?.passportPercent ?: nfcPercent
    val showingPassport = travel?.passport != null || travel?.usbDocument == true || identityPercent != null
    val usbCardAwaitsCan =
        snapshot.cardPresence == CardPresence.PRESENT && !snapshot.accessKnown && !CanSessionStore.hasCan &&
            snapshot.requestsAccess

    val showsUsbCanDialog =
        !preparationActive && !userDismissedUsbCanDialog &&
            snapshot.cardPresence == CardPresence.PRESENT &&
            (usbCardAwaitsCan || (isSubmittingUsbCan && snapshot.status == ReaderConnectionStatus.CHECKING))

    val fallbackRemoteName = remember { kotlinx.coroutines.flow.MutableStateFlow<String?>(null) }
    val remoteHolderName by (remoteCardModel?.holderName ?: fallbackRemoteName).collectAsState()

    LaunchedEffect(Unit) {
        remoteCardModel?.refresh()
    }

    if (authenticationPreparation != null && preparationState != null) {
        AuthenticationPreparationDialog(
            authenticationPreparation,
            preparationState,
            nfcProblem = if (preferUsb) null else nfcSnapshot.cardProblem,
            nfcCardKind = if (preferUsb) null else nfcSnapshot.cardKind,
            nfcStatus =
                if (preferUsb || nfcSnapshot.status == NfcReaderStatus.NOT_AVAILABLE) {
                    null
                } else {
                    nfcSnapshot.status
                },
        )
    }

    val usbActivationRequired = snapshot.status == ReaderConnectionStatus.ACTIVATION_REQUIRED
    val nfcActivationRequired = nfcSnapshot.status == NfcReaderStatus.ACTIVATION_REQUIRED
    val isActivationRequired = !showingPassport && (usbActivationRequired || (!preferUsb && nfcActivationRequired))

    var destination by rememberSaveable { mutableStateOf(MainDestination.HOME) }

    // A card awaiting activation shows the activation form in place of the
    // home screen, as on the iPhone; a holder who leaves the form sees the
    // home screen, whose identity row leads back.
    var activationDismissed by rememberSaveable { mutableStateOf(false) }
    // The choice to leave the form is forgotten when the card's reading
    // stops saying activation, not on a first reading that has not said it
    // yet, as after the activity is recreated and the reader reconnects.
    var activationWasRequired by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(isActivationRequired) {
        if (!isActivationRequired && activationWasRequired) activationDismissed = false
        activationWasRequired = isActivationRequired
    }
    val wantedDestination =
        if (isActivationRequired && !activationDismissed && destination == MainDestination.HOME) {
            MainDestination.CARD_MANAGEMENT
        } else {
            destination
        }

    // The card management screen opens at once and asks the card; its
    // title, counters and lengths fill in as the card answers.
    val managementCardReady =
        usbCardReady || nfcSnapshot.status == NfcReaderStatus.CARD_READY || isActivationRequired
    val managementService =
        if (usbCardReady || usbActivationRequired) cardManagementService else nfcCardManagementService
    // A replacement NFC tag needs a new health reading and empty activation fields.
    val activationTag = nfcSnapshot.tagGeneration.takeIf { isActivationRequired && !usbActivationRequired }
    val healthReading =
        remember(managementService, managementCardReady, isActivationRequired, activationTag) { CardHealthReading() }

    // Signing follows the one-transport rule: a wired reader signs on
    // its open session, while a contactless card is never assumed
    // present — the holder taps it when prompted.
    val nfcSigningAvailable = !preferUsb && nfcAvailable
    val remoteSigningAvailable = !hasNfc && remoteHolderName != null
    // Signing needs an identity this phone has read from an activated card,
    // as on the iPhone, where the drop area appears with the identity: a
    // reader with an open card, a contactless card whose holder is known,
    // or a remote card with a holder.
    val cardOperationsAllowed = !showingPassport && !isActivationRequired
    val signingAvailable =
        cardOperationsAllowed &&
            (usbCardReady || (nfcSigningAvailable && nfcSnapshot.holderName != null) || remoteSigningAvailable)
    val localPin2RequiresChange =
        cardOperationsAllowed &&
            if (usbCardReady) {
                snapshot.pin2RequiresChangeBeforeSigning
            } else if (nfcSigningAvailable && nfcSnapshot.holderName != null) {
                nfcSnapshot.pin2RequiresChangeBeforeSigning
            } else {
                false
            }
    val signingBlockedByInitialPin2 = signingAvailable && localPin2RequiresChange

    val permissionContext = LocalContext.current
    // Turning remote use on is the only moment the tablet asks for the
    // local network; a failure for it asks again from its retry.
    var requesterPermissionPending by remember { mutableStateOf<RequesterPermissionPending?>(null) }
    val requesterPermissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            when (requesterPermissionPending) {
                RequesterPermissionPending.ENABLE -> {
                    if (granted) remoteCardModel?.setRemoteUseEnabled(true)
                }

                RequesterPermissionPending.RETRY_SEARCH -> {
                    if (granted) remoteCardModel?.dismissFailure()
                }

                null -> {}
            }
            requesterPermissionPending = null
        }

    fun requesterPermissionOrRun(pending: RequesterPermissionPending) {
        if (LocalNetworkPermission.isGranted(permissionContext)) {
            when (pending) {
                RequesterPermissionPending.ENABLE -> remoteCardModel?.setRemoteUseEnabled(true)
                RequesterPermissionPending.RETRY_SEARCH -> remoteCardModel?.dismissFailure()
            }
            return
        }
        requesterPermissionPending = pending
        requesterPermissionLauncher.launch(LocalNetworkPermission.NAME)
    }
    val notificationPermissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) RappCustodianService.refreshNotification(permissionContext)
        }
    val remoteAccessServing =
        rappPairingModel?.let { it.isRemoteAccessEnabled && it.pairedDevices.isNotEmpty() } ?: false
    LaunchedEffect(remoteAccessServing) {
        if (remoteAccessServing &&
            ContextCompat.checkSelfPermission(permissionContext, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    rappInbox?.currentRequest?.let { req ->
        RappAuthorizationDialog(request = req)
    }

    rappInbox?.currentNotice?.let { notice ->
        AlertDialog(
            onDismissRequest = rappInbox::dismissNotice,
            text = { Text(stringResource(notice)) },
            confirmButton = {
                TextButton(onClick = rappInbox::dismissNotice) { Text(stringResource(android.R.string.ok)) }
            },
        )
    }

    rappInbox?.currentTapPrompt?.let { prompt ->
        RappCardTapDialog(
            prompt = prompt,
            preferUsb = preferUsb,
            nfcStatus = nfcSnapshot.status,
            accessNumberKnown = nfcSnapshot.isPrimed || CanSessionStore.availability.collectAsState().value,
            cardKind = nfcSnapshot.cardKind,
            pin1AttemptsLeft = nfcSnapshot.pin1AttemptsLeft,
            pin1Answer = nfcSnapshot.pin1Answer,
            cardProblem = nfcSnapshot.cardProblem,
            onSubmitAccessNumber = { can -> onNfcConnect(can, null) },
            onSubmitOrganizationPin1 = { pin1 -> onNfcConnect(null, pin1) },
        )
    }

    if (!showingPassport && !preparationActive && rappInbox?.currentTapPrompt == null && nfcSnapshot.awaitingCard) {
        NfcCardTapDialog(
            snapshot = nfcSnapshot,
            onCancel = {
                travel?.clearPassport()
                onCancelAwaitingCard()
            },
        )
    }

    var validationUri by remember { mutableStateOf<Uri?>(null) }
    val verifyPicker =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri != null) {
                validationUri = uri
                destination = MainDestination.VERIFY
            }
        }

    val leaveCard: () -> Unit = {
        if (isActivationRequired) {
            if (usbActivationRequired) activationDismissed = true else onDismissNfcActivation(nfcSnapshot)
        }
        healthReading.forget()
        destination = MainDestination.HOME
    }
    BackHandler(enabled = wantedDestination != MainDestination.HOME) {
        rappPairingModel?.reset()
        validationUri = null
        leaveCard()
    }

    val effectiveHolderName =
        if (usbCardReady) {
            snapshot.holderName
        } else {
            nfcSnapshot.holderName ?: snapshot.holderName ?: remoteHolderName
        }
    val effectiveDetails =
        if (usbCardReady) {
            snapshot.cardDetails
        } else {
            nfcSnapshot.cardDetails ?: snapshot.cardDetails
        }
    val performFullIdentityReset: () -> Unit = {
        onForgetPrimedCard()
        CanSessionStore.drop()
        pinCache?.clear()
        fi.refineid.android.browser.BrowserSessionStorage
            .clear()
        onPin1Changed()
        rappPairingModel?.terminate()
        remoteCardModel?.forget()
    }
    val forgetIdentity: (() -> Unit)? =
        if (usbCardReady) {
            null
        } else {
            performFullIdentityReset
        }

    val cardItems =
        buildList {
            if (snapshot.availableReaders.size > 1) {
                snapshot.availableReaders.forEach { reader ->
                    val readerTitle =
                        reader.holderName
                            ?: if (reader.cardPresence == CardPresence.PRESENT) {
                                stringResource(R.string.card_transport_usb)
                            } else {
                                reader.name
                            }
                    add(
                        CardIdentityItem(
                            id = "reader/${reader.deviceId}",
                            title = readerTitle,
                            transportLabel = reader.name,
                            isActivationRequired = reader.isActivationRequired,
                            isSelected = reader.isSelected,
                            details = if (reader.isSelected) snapshot.cardDetails else null,
                            onSelect = { onSelectUsbDevice(reader.deviceId) },
                        ),
                    )
                }
            } else if (usbCardReady || snapshot.status == ReaderConnectionStatus.ACTIVATION_REQUIRED) {
                val title = snapshot.holderName ?: stringResource(R.string.card_transport_usb)
                add(
                    CardIdentityItem(
                        id = "reader/active",
                        title = title,
                        transportLabel = stringResource(R.string.card_transport_usb),
                        isActivationRequired = snapshot.status == ReaderConnectionStatus.ACTIVATION_REQUIRED,
                        isSelected = true,
                        details = snapshot.cardDetails,
                    ),
                )
            }

            if (snapshot.showNfcIdentity(nfcSnapshot)) {
                val title = nfcSnapshot.holderName ?: stringResource(R.string.card_transport_nfc)
                add(
                    CardIdentityItem(
                        id = "contactless/active",
                        title = title,
                        transportLabel = stringResource(R.string.card_transport_nfc),
                        isActivationRequired = nfcSnapshot.status == NfcReaderStatus.ACTIVATION_REQUIRED,
                        isSelected = !preferUsb,
                        details = nfcSnapshot.cardDetails,
                        onForget = forgetIdentity,
                    ),
                )
            }
        }

    // Remote Access prepares the card only when the holder turns it on, and
    // never asks for PIN 1 (remoteAccessPreparation).
    val readyRemoteAccess: (RemoteAccessAction, () -> Unit) -> Unit = { action, onReady ->
        val purpose =
            remoteAccessPreparation(
                action = action,
                cardReachable = cardOperationsAllowed && (usbCardReady || nfcSnapshot.holderName != null),
            )
        val preparation = authenticationPreparation
        if (purpose != null && preparation != null) {
            preparation.start(purpose, onReady = onReady)
        } else {
            onReady()
        }
    }

    val browserAvailable =
        (
            snapshot.cardPresence == CardPresence.PRESENT || effectiveHolderName != null ||
                (hasNfc && nfcSnapshot.status != NfcReaderStatus.TURNED_OFF)
        ) &&
            !isActivationRequired
    // PIN management and browser actions need a selected login card.
    // Standalone travel reads have no such requirement.
    val cardAvailable =
        cardOperationsAllowed &&
            (usbCardReady || effectiveHolderName != null || remoteSigningAvailable)

    // The browser covers the whole window, so it is drawn here and not by the
    // row that opens it: the destination stays composed underneath and the
    // browser owns the screen until the holder closes it. One tap prepares the
    // card once; every browser prompt follows it.
    var browserOpen by remember { mutableStateOf(false) }
    val browserService =
        when {
            snapshot.cardPresence == CardPresence.PRESENT -> browserCardService
            hasNfc -> nfcCardService ?: browserCardService
            else -> remoteCardModel?.authenticationCardService ?: nfcCardService ?: browserCardService
        }
    val browserNfcStatus =
        if (usbCardReady || nfcSnapshot.status == NfcReaderStatus.NOT_AVAILABLE) {
            null
        } else {
            nfcSnapshot.status
        }
    val prepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)? =
        authenticationPreparation?.let { preparation ->
            { action, cancelled -> preparation.start(AuthenticationPurpose.SIGN_IN, cancelled, action) }
        }

    val passportReady = travel?.hasNfcPassport == true
    val servesRemoteAccess =
        rappRole == RappDeviceRole.CUSTODIAN &&
            (usbCardReady || (!preferUsb && (nfcSnapshot.isPrimed || passportReady)))
    val openRemoteAccess = {
        destination = MainDestination.PAIRING
        readyRemoteAccess(RemoteAccessAction.OPEN_PAGE) {}
    }
    // Consume this presentation once, including when another workflow owns the screen.
    val idleHome =
        wantedDestination == MainDestination.HOME && !browserOpen && !hidePassive && !showingPassport &&
            rappInbox?.currentRequest == null && rappInbox?.currentNotice == null && rappInbox?.travel == null &&
            effectiveHolderName == null && cardItems.isEmpty() && hasNfc
    val observation = nfcSnapshot.observation
    val eligible = idleHome && nfcSnapshot.offersEntryOnTap() && !CanSessionStore.hasCan
    var offer by remember(observation) { mutableStateOf(eligible) }
    val openingObserved = observation != null && nfcSnapshot.status == NfcReaderStatus.CONNECTING
    if (!eligible && !openingObserved && offer) SideEffect { offer = false }

    when (wantedDestination) {
        MainDestination.HOME -> {
            // An explicit read may start with the reader empty. Adopt its first
            // presentation only, retaining the CAN field while recognition runs.
            var beforeTap by remember { mutableStateOf(false) }
            var manual by remember(observation) { mutableStateOf(beforeTap) }
            if (observation != null && beforeTap) SideEffect { beforeTap = false }
            if (preferUsb && manual) {
                SideEffect {
                    manual = false
                    beforeTap = false
                }
            }
            val readCard: (CanSubmission) -> Unit = { can ->
                if (preferUsb) {
                    can.close()
                } else if (travel != null) {
                    travel.readIdentity(can, usb = false, observation = observation)
                } else {
                    onNfcConnect(can, null)
                }
            }
            val showManual = manual && !preferUsb && !openingObserved
            if (showManual || (offer && eligible)) {
                key(if (manual) null else observation) {
                    ReadCardNfcDialog(
                        snapshot = nfcSnapshot,
                        onDismiss = {
                            beforeTap = false
                            manual = false
                            offer = false
                        },
                        onConnect = readCard,
                        onOpenOrganization = { pin ->
                            if (observation != null) {
                                onObservedOrganization(observation, pin)
                            } else {
                                onNfcConnect(null, pin)
                            }
                        },
                    )
                }
            }
            HomeScreen(
                signingAvailable = signingAvailable && !signingBlockedByInitialPin2,
                signingBlockedByInitialPin2 = signingBlockedByInitialPin2,
                pin2AttentionNeeded = localPin2RequiresChange,
                cardAvailable = cardAvailable,
                browserAvailable = browserAvailable,
                holderName = effectiveHolderName,
                hasNfc = hasNfc,
                servesRemoteAccess = servesRemoteAccess,
                preferUsb = preferUsb,
                isActivationRequired = isActivationRequired,
                cards = cardItems,
                identityPercent = identityPercent,
                travel = travel,
                onForgetIdentity = forgetIdentity,
                onWrongPin = onAuthenticationRejected ?: performFullIdentityReset,
                onOpenDiagnostics = { destination = MainDestination.DIAGNOSTICS },
                browserCardService = browserService,
                onPrepareAuthentication = prepareAuthentication,
                onOpenBrowser = { browserOpen = true },
                pinCache = pinCache,
                nfcStatus = browserNfcStatus,
                nfcSnapshot = nfcSnapshot,
                onShowNfcRead = {
                    travel?.clearPassport()
                    val currentCan = CanSessionStore.copySubmission()
                    if (currentCan != null && nfcSnapshot.cardKind != NfcCardKind.ORGANIZATION) {
                        readCard(currentCan)
                    } else {
                        currentCan?.close()
                        beforeTap = observation == null
                        manual = true
                    }
                },
                timestampAuthorityRepository = timestampAuthorityRepository,
                onOpenVerify = { verifyPicker.launch(arrayOf("*/*")) },
                onOpenSign = { destination = MainDestination.SIGN },
                onOpenRemoteAccess = openRemoteAccess,
                showsRequesterPairingRow = rappRole == RappDeviceRole.REQUESTER,
                requesterRemoteUseOn =
                    remoteCardModel?.remoteUseEnabled?.collectAsState()?.value ?: false,
                onOpenRequesterPairing = { destination = MainDestination.REQUESTER_PAIRING },
                onOpenCardManagement = { destination = MainDestination.CARD_MANAGEMENT },
                onRequestUsbCan =
                    if (usbCardAwaitsCan) {
                        { userDismissedUsbCanDialog = false }
                    } else {
                        null
                    },
                rappPairingModel = rappPairingModel,
            )
        }

        MainDestination.VERIFY -> {
            SubScreen(
                title = stringResource(R.string.verify),
                tag = UiAutomationIds.VERIFY_SCREEN,
                onBack = {
                    validationUri = null
                    destination = MainDestination.HOME
                },
            ) {
                DocumentValidationHarness(initialUri = validationUri)
            }
        }

        MainDestination.SIGN -> {
            val current = signingTransport(snapshot, nfcSnapshot, usbSessionGeneration())
            val selected = remember { current }
            val selectionReady =
                selected != null && selected == current && signingAvailable && !signingBlockedByInitialPin2
            SubScreen(
                title = stringResource(R.string.sign),
                tag = UiAutomationIds.SIGN_SCREEN,
                onBack = { destination = MainDestination.HOME },
            ) {
                DocumentSigningHarness(
                    signingAvailable = selectionReady,
                    cardService =
                        when (selected) {
                            is SigningTransport.Usb -> qualifiedCardService
                            is SigningTransport.Nfc -> nfcQualifiedCardService
                            null -> null
                        },
                    tap =
                        if (selected is SigningTransport.Nfc) {
                            DocumentSignTap(
                                begin = onSignBeginTap,
                                end = onSignEndTap,
                                canRequired = !nfcSnapshot.isPrimed && nfcSnapshot.cardKind != NfcCardKind.ORGANIZATION,
                            )
                        } else {
                            null
                        },
                    timestampAuthorityRepository = timestampAuthorityRepository,
                    onComplete = { destination = MainDestination.HOME },
                    onPin2ChangeRequired = { service ->
                        when {
                            service === qualifiedCardService -> {
                                val generation = usbSessionGeneration.invoke()
                                val notify: () -> Unit = { onUsbPin2RequiresChange(true, generation) }
                                notify
                            }

                            service === nfcQualifiedCardService -> {
                                val generation = nfcSessionGeneration.invoke()
                                val notify: () -> Unit = { onNfcPin2RequiresChange(true, generation) }
                                notify
                            }

                            else -> {
                                {}
                            }
                        }
                    },
                )
            }
        }

        MainDestination.PAIRING -> {
            SubScreen(
                title = stringResource(R.string.pair_computer),
                tag = "RappPairingScreen",
                onBack = {
                    rappPairingModel?.reset()
                    destination = MainDestination.HOME
                },
            ) {
                rappPairingModel?.let { model ->
                    RappPairingScreen(
                        model = model,
                        onEnableRemoteAccess = {
                            readyRemoteAccess(RemoteAccessAction.TURN_ON) { model.setRemoteAccessEnabled(true) }
                        },
                    )
                }
            }
        }

        MainDestination.REQUESTER_PAIRING -> {
            SubScreen(
                title = stringResource(R.string.pair_computer),
                tag = UiAutomationIds.REQUESTER_PAIRING_SCREEN,
                onBack = {
                    remoteCardModel?.cancelSearch()
                    destination = MainDestination.HOME
                },
            ) {
                remoteCardModel?.let { model ->
                    RappRequesterPairingScreen(
                        remoteCardModel = model,
                        onToggleRemoteUse = { enabled ->
                            if (enabled) {
                                requesterPermissionOrRun(RequesterPermissionPending.ENABLE)
                            } else {
                                model.setRemoteUseEnabled(false)
                            }
                        },
                        onRequestLocalNetwork = {
                            requesterPermissionOrRun(RequesterPermissionPending.RETRY_SEARCH)
                        },
                    )
                }
            }
        }

        MainDestination.CARD_MANAGEMENT -> {
            // The title already shown stays while the card is asked again.
            val decidedTitle = cardManagementTitle(healthReading.health, isActivationRequired)
            var shownTitle by remember(activationTag) { mutableStateOf(decidedTitle) }
            SideEffect { if (decidedTitle != null) shownTitle = decidedTitle }
            SubScreen(
                title =
                    when (decidedTitle ?: shownTitle) {
                        null -> {
                            ""
                        }

                        CardManagementTitle.CARD_PINS -> {
                            stringResource(R.string.card_pins)
                        }

                        CardManagementTitle.IDENTITY_CARD_ACTIVATION -> {
                            stringResource(
                                R.string.identity_card_activation,
                            )
                        }

                        CardManagementTitle.ORGANISATION_CARD_ACTIVATION -> {
                            stringResource(
                                R.string.organisation_card_activation,
                            )
                        }
                    },
                tag = "CardManagementScreen",
                onBack = leaveCard,
            ) {
                CardManagementScreen(
                    cardManagementService = managementService,
                    onConnectNfc = { can ->
                        onNfcConnect(can, null)
                    },
                    nfcSnapshot = nfcSnapshot,
                    onOpenOrganization = { pin1 -> onNfcConnect(null, pin1) },
                    isCardReady = managementCardReady,
                    activationRequired = isActivationRequired,
                    pinCache = pinCache,
                    onPin1Changed = onPin1Changed,
                    onPin2ChangeState = { service ->
                        when {
                            service === cardManagementService -> {
                                val generation = usbSessionGeneration.invoke()
                                val update: (Boolean) -> Unit = { required ->
                                    onUsbPin2RequiresChange(required, generation)
                                }
                                update
                            }

                            service === nfcCardManagementService -> {
                                val generation = nfcSessionGeneration.invoke()
                                val update: (Boolean) -> Unit = { required ->
                                    onNfcPin2RequiresChange(required, generation)
                                }
                                update
                            }

                            else -> {
                                { _ -> }
                            }
                        }
                    },
                    onActivationSucceeded = {
                        destination = MainDestination.HOME
                    },
                    reading = healthReading,
                )
            }
        }

        MainDestination.DIAGNOSTICS -> {
            var refreshKey by remember { mutableIntStateOf(0) }
            val context = LocalContext.current
            val diagSnapshot =
                remember(refreshKey, nfcSnapshot, snapshot, effectiveHolderName, effectiveDetails) {
                    DiagnosticsCollector.collect(
                        context = context,
                        nfcReaderStatus = nfcSnapshot.status,
                        usbReaderStatus = snapshot.status,
                        cardDetails = effectiveDetails,
                    )
                }
            SubScreen(
                title = stringResource(R.string.diagnostics),
                tag = UiAutomationIds.DIAGNOSTICS_SCREEN,
                onBack = { destination = MainDestination.HOME },
            ) {
                DiagnosticsScreen(
                    snapshot = diagSnapshot,
                    onRefresh = { refreshKey++ },
                    onClearLogs = { AppTrace.clearTraceLog() },
                )
            }
        }
    }

    // A session lasts while a card service can answer it; losing the service
    // ends the session instead of holding it open for the next card.
    LaunchedEffect(browserService) {
        if (browserService == null) browserOpen = false
    }

    // Above every destination until the holder closes it.
    val openBrowserService = browserService
    if (browserOpen && openBrowserService != null) {
        BrowserScreen(
            cardService = openBrowserService,
            pinCache = pinCache,
            nfcStatus = browserNfcStatus,
            nfcPrimed = nfcSnapshot.isPrimed,
            nfcCardKind = nfcSnapshot.cardKind,
            nfcCardProblem = nfcSnapshot.cardProblem,
            onNfcConnect = { can, pin1 -> onNfcConnect(can, pin1) },
            onPrepareAuthentication = prepareAuthentication,
            onWrongPin = onAuthenticationRejected ?: performFullIdentityReset,
            onClose = {
                AppTrace.browserClosed()
                browserOpen = false
            },
        )
    }

    NfcScreenCounter(showInitial = browserOpen || wantedDestination != MainDestination.HOME)
    travel?.let { TravelDialog(it, rappInbox?.takeIf { inbox -> inbox.isForeground }?.travel) }
    if (!showingPassport && showsUsbCanDialog && travel?.view == null && rappInbox?.travel == null) {
        ReaderCanDialog(
            status = snapshot.status,
            onDismiss = {
                userDismissedUsbCanDialog = true
            },
            onConnect = { can ->
                isSubmittingUsbCan = true
                if (travel != null) travel.readIdentity(can, usb = true) else onReaderConnect(can)
            },
        )
    }
}

/**
 * The reference home: terse grouped navigation — the Document rows
 * first, then the card, then the browser — every workflow on its own
 * pushed screen. A row is listed only while its workflow can run.
 */
@Suppress("FunctionName", "ktlint:standard:function-naming", "LongParameterList")
@Composable
private fun HomeScreen(
    signingAvailable: Boolean,
    signingBlockedByInitialPin2: Boolean = false,
    pin2AttentionNeeded: Boolean = false,
    cardAvailable: Boolean,
    browserAvailable: Boolean = false,
    onPrepareAuthentication: ((() -> Unit, () -> Unit) -> Unit)? = null,
    onOpenBrowser: () -> Unit = {},
    holderName: String?,
    hasNfc: Boolean = true,
    servesRemoteAccess: Boolean,
    preferUsb: Boolean,
    isActivationRequired: Boolean = false,
    cards: List<CardIdentityItem> = emptyList(),
    identityPercent: Int?,
    travel: TravelController? = null,
    onForgetIdentity: (() -> Unit)?,
    onWrongPin: (() -> Unit)? = null,
    onOpenDiagnostics: () -> Unit = {},
    browserCardService: AuthenticationCardService?,
    pinCache: AuthenticationPinCache?,
    nfcStatus: NfcReaderStatus?,
    nfcSnapshot: NfcReaderSnapshot,
    onShowNfcRead: () -> Unit,
    timestampAuthorityRepository: TimestampAuthorityRepository?,
    onOpenVerify: () -> Unit,
    onOpenSign: () -> Unit,
    onOpenRemoteAccess: () -> Unit,
    showsRequesterPairingRow: Boolean = false,
    requesterRemoteUseOn: Boolean = false,
    onOpenRequesterPairing: () -> Unit = {},
    onOpenCardManagement: () -> Unit,
    onRequestUsbCan: (() -> Unit)? = null,
    rappPairingModel: RappPairingModel? = null,
) {
    Scaffold(
        modifier =
            Modifier
                .semantics { testTagsAsResourceId = true }
                .testTag(UiAutomationIds.MAIN_SCREEN),
        bottomBar = {
            if (BuildDiagnostics.DIAGNOSTICS_VIEW_ENABLED) {
                DiagnosticsFooter(
                    onOpenDiagnostics = onOpenDiagnostics,
                )
            }
        },
    ) { contentPadding ->
        Column(
            modifier =
                Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(contentPadding)
                    .padding(
                        horizontal = AppLayout.contentPadding,
                        vertical = AppLayout.sectionPadding,
                    ),
            verticalArrangement = Arrangement.spacedBy(AppLayout.largePadding),
        ) {
            Section(stringResource(R.string.section_document)) {
                NavigationGroup {
                    NavigationRow(
                        icon = Icons.Outlined.CheckCircle,
                        label = stringResource(R.string.verify),
                        tag = UiAutomationIds.VERIFY_ROW,
                        onClick = onOpenVerify,
                    )
                    if (signingBlockedByInitialPin2) {
                        HorizontalDivider(modifier = Modifier.padding(start = GROUP_DIVIDER_INSET))
                        val warning = warningContainerColors()
                        Row(
                            modifier =
                                Modifier
                                    .fillMaxWidth()
                                    .clickable(onClick = onOpenCardManagement)
                                    .padding(horizontal = AppLayout.contentPadding, vertical = AppLayout.rowPadding)
                                    .testTag(UiAutomationIds.PIN2_CHANGE_REQUIRED_NOTICE),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(AppLayout.contentPadding),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Warning,
                                contentDescription = null,
                                tint = warning.content,
                                modifier = Modifier.size(AppLayout.iconSize),
                            )
                            Text(
                                text = stringResource(R.string.pin2_change_required_before_signing),
                                color = warning.content,
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    } else if (signingAvailable) {
                        HorizontalDivider(modifier = Modifier.padding(start = GROUP_DIVIDER_INSET))
                        NavigationRow(
                            icon = Icons.Outlined.Create,
                            label = stringResource(R.string.sign),
                            tag = UiAutomationIds.SIGN_ROW,
                            onClick = onOpenSign,
                        )
                    }
                }
            }

            if (cardAvailable || showsRequesterPairingRow || servesRemoteAccess) {
                Section(stringResource(R.string.card)) {
                    NavigationGroup {
                        // Only a phone with NFC serves Remote Access; a tablet is a computer.
                        if (servesRemoteAccess) {
                            val isRemoteEnabled = rappPairingModel?.isRemoteAccessEnabled ?: false
                            NavigationRow(
                                icon = painterResource(R.drawable.ic_satellite_alt),
                                label = stringResource(R.string.pair_computer),
                                tag = "RappPairingRow",
                                iconTint =
                                    if (isRemoteEnabled) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                stateDescription =
                                    stringResource(if (isRemoteEnabled) R.string.on else R.string.off),
                                onClick = onOpenRemoteAccess,
                            )
                            if (cardAvailable) {
                                HorizontalDivider(modifier = Modifier.padding(start = GROUP_DIVIDER_INSET))
                            }
                        } else if (showsRequesterPairingRow) {
                            NavigationRow(
                                icon = painterResource(R.drawable.ic_satellite_alt),
                                label = stringResource(R.string.pair_computer),
                                tag = UiAutomationIds.REQUESTER_PAIRING_ROW,
                                iconTint =
                                    if (requesterRemoteUseOn) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                stateDescription =
                                    stringResource(if (requesterRemoteUseOn) R.string.on else R.string.off),
                                onClick = onOpenRequesterPairing,
                            )
                            if (cardAvailable) {
                                HorizontalDivider(modifier = Modifier.padding(start = GROUP_DIVIDER_INSET))
                            }
                        }
                        if (cardAvailable) {
                            val pinsTint =
                                if (pin2AttentionNeeded) {
                                    warningContainerColors().content
                                } else {
                                    null
                                }
                            NavigationRow(
                                icon = Icons.Outlined.Lock,
                                label = stringResource(R.string.card_pins),
                                tag = "manageCard",
                                iconTint = pinsTint,
                                onClick = onOpenCardManagement,
                            )
                            HorizontalDivider(modifier = Modifier.padding(start = GROUP_DIVIDER_INSET))
                        }
                        if (cardAvailable) {
                            BrowserHarness(
                                cardService = browserCardService,
                                enabled = browserAvailable,
                                onPrepareAuthentication = onPrepareAuthentication,
                                onOpen = onOpenBrowser,
                                launcher = { onOpen ->
                                    NavigationRow(
                                        icon = painterResource(R.drawable.ic_globe),
                                        label = stringResource(R.string.browser),
                                        tag = UiAutomationIds.BROWSER_ACTION,
                                        enabled = browserAvailable,
                                        onClick = onOpen,
                                    )
                                },
                            )
                        }
                    }
                }
            }

            IdentitySection(
                holderName = holderName,
                hasNfc = hasNfc,
                preferUsb = preferUsb,
                isActivationRequired = isActivationRequired,
                onForget = onForgetIdentity,
                onShowNfcRead = onShowNfcRead,
                nfcSnapshot = nfcSnapshot,
                onOpenActivation = onOpenCardManagement,
                pinCache = pinCache,
                cards = cards,
                identityPercent = identityPercent,
                travel = travel,
                onRequestUsbCan = onRequestUsbCan,
            )

            if (BuildDiagnostics.TIMESTAMP_SETTINGS_ENABLED) {
                TimestampSettingsRow(timestampAuthorityRepository)
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun DiagnosticsFooter(onOpenDiagnostics: () -> Unit) {
    Surface(
        modifier =
            Modifier
                .fillMaxWidth()
                .clickable(onClick = onOpenDiagnostics)
                .testTag(UiAutomationIds.DIAGNOSTICS_BUTTON),
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 2.dp,
    ) {
        Row(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(vertical = AppLayout.rowGap, horizontal = AppLayout.contentPadding),
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_android),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(AppLayout.smallIconSize),
            )
            Spacer(modifier = Modifier.width(AppLayout.itemGap))
            val diagnosticsLabel = stringResource(R.string.diagnostics)
            Text(
                text = "$diagnosticsLabel - ${BuildConfig.VERSION_NAME} (${BuildConfig.BUILD_NUMBER})",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming", "LongParameterList")
@Composable
private fun IdentitySection(
    holderName: String?,
    hasNfc: Boolean = true,
    preferUsb: Boolean,
    isActivationRequired: Boolean = false,
    onForget: (() -> Unit)?,
    onShowNfcRead: () -> Unit,
    nfcSnapshot: NfcReaderSnapshot,
    onOpenActivation: () -> Unit = {},
    pinCache: AuthenticationPinCache? = null,
    cards: List<CardIdentityItem> = emptyList(),
    identityPercent: Int?,
    travel: TravelController? = null,
    onRequestUsbCan: (() -> Unit)? = null,
) {
    val rowAction =
        identityRowAction(
            hasHolder = holderName != null,
            usbCanRequested = onRequestUsbCan != null,
            hasNfc = hasNfc,
            preferUsb = preferUsb,
            activationRequired = isActivationRequired,
        )

    Section(stringResource(R.string.section_identity)) {
        NavigationGroup {
            val document = travel?.takeIf { it.passport != null || it.usbDocument }
            if (identityPercent != null) {
                Column(
                    Modifier.fillMaxWidth().padding(ROW_HORIZONTAL_PADDING, ROW_VERTICAL_PADDING),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(SECTION_ITEM_SPACING),
                ) {
                    Text(stringResource(R.string.travel_hold))
                    DocumentProgress(identityPercent)
                }
            } else if (document != null) {
                SingleIdentityRow(
                    holderName = document.passport?.data?.displayName ?: stringResource(R.string.travel_title),
                    rowAction = IdentityRowAction.NOTHING,
                    onDetails = document::openPassport,
                    pinCache = null,
                    onForget = document::forgetDocument,
                    onOpenActivation = {},
                    onShowNfcRead = onShowNfcRead,
                    onRequestUsbCan = null,
                )
            } else if (cards.size > 1) {
                cards.forEachIndexed { index, card ->
                    if (index > 0) {
                        HorizontalDivider(modifier = Modifier.padding(start = GROUP_DIVIDER_INSET))
                    }
                    CardItemRow(
                        card = card,
                        onClick = {
                            when {
                                card.isSelected && card.isActivationRequired -> onOpenActivation()
                                card.isSelected && onRequestUsbCan != null && card.details == null -> onRequestUsbCan()
                                travel?.canOpen(card) == true -> travel.open(card)
                                else -> card.onSelect?.invoke()
                            }
                        },
                    )
                }
            } else {
                SingleIdentityRow(
                    holderName = holderName,
                    rowAction = rowAction,
                    readLabel = nfcSnapshot.readLabel(),
                    onDetails =
                        cards.singleOrNull()?.let { card ->
                            if (travel?.canOpen(card) == true) {
                                { travel.open(card) }
                            } else {
                                null
                            }
                        },
                    pinCache = pinCache,
                    onForget = onForget,
                    onOpenActivation = onOpenActivation,
                    onShowNfcRead = onShowNfcRead,
                    onRequestUsbCan = onRequestUsbCan,
                )
            }
        }
    }

    if (travel?.passportFailed == true) {
        Text(stringResource(R.string.card_read_failed), color = MaterialTheme.colorScheme.error)
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming", "LongParameterList")
@Composable
private fun SingleIdentityRow(
    holderName: String?,
    rowAction: IdentityRowAction,
    onDetails: (() -> Unit)?,
    pinCache: AuthenticationPinCache?,
    onForget: (() -> Unit)?,
    onOpenActivation: () -> Unit,
    onShowNfcRead: () -> Unit,
    onRequestUsbCan: (() -> Unit)?,
    readLabel: Int = R.string.read_document,
) {
    Row(
        modifier =
            Modifier
                .fillMaxWidth()
                .then(
                    when (rowAction) {
                        IdentityRowAction.REQUEST_USB_CAN -> {
                            Modifier.clickable { onRequestUsbCan?.invoke() }
                        }

                        IdentityRowAction.ASK_NFC_READ -> {
                            Modifier.clickable(onClick = onShowNfcRead)
                        }

                        IdentityRowAction.ACTIVATE_CARD -> {
                            Modifier.clickable(onClick = onOpenActivation)
                        }

                        IdentityRowAction.NOTHING -> {
                            if (holderName != null && onDetails != null) {
                                Modifier.clickable(onClick = onDetails)
                            } else {
                                Modifier
                            }
                        }

                        IdentityRowAction.CONNECT_CARD -> {
                            Modifier
                        }
                    },
                ).padding(horizontal = ROW_HORIZONTAL_PADDING, vertical = ROW_VERTICAL_PADDING)
                .testTag(UiAutomationIds.IDENTITY_ROW),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(ROW_ITEM_SPACING),
    ) {
        Icon(
            imageVector = Icons.Outlined.Person,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(ROW_ICON_SIZE),
        )
        if (rowAction == IdentityRowAction.ACTIVATE_CARD) {
            Text(
                text = stringResource(R.string.activate_card),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(ROW_LABEL_WEIGHT),
            )
        } else if (holderName != null) {
            Text(
                text = holderName,
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(ROW_LABEL_WEIGHT),
            )
        } else {
            Text(
                text =
                    stringResource(
                        when (rowAction) {
                            IdentityRowAction.REQUEST_USB_CAN -> R.string.access_number_required
                            IdentityRowAction.ASK_NFC_READ -> readLabel
                            IdentityRowAction.NOTHING -> R.string.no_card_in_reader
                            IdentityRowAction.CONNECT_CARD, IdentityRowAction.ACTIVATE_CARD -> R.string.connect_id_card
                        },
                    ),
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(ROW_LABEL_WEIGHT),
            )
        }
        // A chevron only where a tap opens a page; a prompt is not a page.
        val opensPage =
            rowAction == IdentityRowAction.ACTIVATE_CARD || onDetails != null
        if (rowAction != IdentityRowAction.ACTIVATE_CARD &&
            (holderName != null || pinCache?.hasPin == true) && onForget != null
        ) {
            ForgetIdentityButton(onForget = onForget)
        } else if (opensPage) {
            Icon(
                imageVector = Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(AppLayout.actionIconSize),
            )
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun ReadCardNfcDialog(
    snapshot: NfcReaderSnapshot,
    onDismiss: () -> Unit,
    onConnect: (CanSubmission) -> Unit,
    onOpenOrganization: (Pin1Submission) -> Unit,
) {
    val canState = remember { TextFieldState() }
    DisposableEffect(canState) { onDispose { canState.clearText() } }
    val canReady = canEntryReady(canState.text)
    val cardKind = snapshot.cardKind
    val organization = cardKind == NfcCardKind.ORGANIZATION
    val status = snapshot.status
    // The tap dialog owns the wait. Cancelling leaves the reader idle,
    // whereas a retap probes the card before opening the channel again.
    var retapping by remember { mutableStateOf(false) }
    if (snapshot.awaitingCard) {
        SideEffect { retapping = true }
        return
    }
    val cancelled = retapping && status == NfcReaderStatus.WAITING_FOR_CARD
    val done = status == NfcReaderStatus.CARD_READY || status == NfcReaderStatus.ACTIVATION_REQUIRED
    if (cancelled || (organization && done)) {
        LaunchedEffect(Unit) { onDismiss() }
        return
    }
    val checkingRetap = retapping && status == NfcReaderStatus.CHECKING
    val opening = checkingRetap || (organization && status == NfcReaderStatus.CONNECTING)
    if (retapping && !checkingRetap) SideEffect { retapping = false }

    val submit = {
        canEntrySubmission(canState.text)?.let { can ->
            onConnect(can)
            onDismiss()
        }
        Unit
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = ScreenSecurity.dialogPolicy),
        title = {
            if (!opening) {
                Text(
                    text = stringResource(snapshot.readLabel()),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(AppLayout.contentPadding),
            ) {
                NfcPromptProgress(waitingForTap = true, enteringCredentials = !opening)
                if (opening) return@Column
                // The access number is ready before the tap; an organization
                // card, which has none, is asked for PIN 1 once it answers.
                when (cardKind) {
                    null, NfcCardKind.PERSONAL -> {
                        NfcCardProblemText(snapshot)
                        val focus = remember { FocusRequester() }
                        LaunchedEffect(focus) { focus.requestFocus() }
                        CanField(
                            state = canState,
                            testTag = UiAutomationIds.NFC_CAN_FIELD,
                            modifier = Modifier.fillMaxWidth().focusRequester(focus),
                            onKeyboardAction = { submit() },
                        )
                    }

                    NfcCardKind.ORGANIZATION -> {
                        OrganizationPin1Entry(
                            attemptsLeft = snapshot.pin1AttemptsLeft,
                            answer = snapshot.pin1Answer,
                            onSubmit = onOpenOrganization,
                        )
                    }
                }
            }
        },
        confirmButton = {
            if (!organization && !opening) {
                Button(
                    onClick = submit,
                    enabled = canReady,
                    modifier = Modifier.testTag(UiAutomationIds.NFC_CONNECT_ACTION),
                ) {
                    Text(stringResource(snapshot.readLabel()))
                }
            }
        },
        dismissButton = {
            OutlinedButton(onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
            }
        },
    )
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun NfcCardTapDialog(
    snapshot: NfcReaderSnapshot,
    onCancel: () -> Unit,
) {
    Dialog(
        onDismissRequest = onCancel,
        properties =
            DialogProperties(
                dismissOnBackPress = true,
                dismissOnClickOutside = false,
                securePolicy = ScreenSecurity.dialogPolicy,
            ),
    ) {
        Card(
            modifier =
                Modifier
                    .fillMaxWidth()
                    .testTag(UiAutomationIds.NFC_CARD_TAP_DIALOG),
            shape = RoundedCornerShape(AppLayout.cardRadius),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(
                modifier = Modifier.padding(AppLayout.largePadding),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(AppLayout.contentPadding),
            ) {
                Text(
                    text = stringResource(R.string.hold_card_against_back),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    textAlign = TextAlign.Center,
                )
                NfcCardProblemText(snapshot)

                NfcPromptProgress(waitingForTap = true)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    OutlinedButton(
                        onClick = onCancel,
                        modifier = Modifier.testTag(UiAutomationIds.NFC_CARD_TAP_CANCEL_ACTION),
                    ) {
                        Text(stringResource(R.string.cancel))
                    }
                }
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun ReaderCanDialog(
    status: ReaderConnectionStatus,
    onDismiss: () -> Unit,
    onConnect: (CanSubmission) -> Unit,
) {
    val canState = remember { TextFieldState() }
    LaunchedEffect(status) {
        if (status == ReaderConnectionStatus.WRONG_ACCESS_NUMBER) {
            canState.clearText()
        }
    }
    val isChecking = status == ReaderConnectionStatus.CHECKING
    val canReady = canEntryReady(canState.text) && !isChecking

    val submit = {
        if (canReady) {
            canEntrySubmission(canState.text)?.let { can ->
                onConnect(can)
            }
        }
    }

    AlertDialog(
        modifier = Modifier.testTag(UiAutomationIds.READER_CAN_DIALOG),
        onDismissRequest = {
            if (!isChecking) {
                onDismiss()
            }
        },
        properties = DialogProperties(securePolicy = ScreenSecurity.dialogPolicy),
        title = {
            if (!isChecking) {
                Text(
                    text = stringResource(R.string.access_number_required),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.SemiBold,
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(AppLayout.contentPadding),
            ) {
                NfcPromptProgress(waitingForTap = true, enteringCredentials = !isChecking)
                if (isChecking) return@Column
                CanField(
                    state = canState,
                    testTag = UiAutomationIds.READER_CAN_FIELD,
                    modifier = Modifier.fillMaxWidth(),
                    onKeyboardAction = { submit() },
                )
            }
        },
        confirmButton = {
            if (!isChecking) {
                Button(
                    onClick = submit,
                    enabled = canReady,
                    modifier = Modifier.testTag(UiAutomationIds.READER_CONNECT_ACTION),
                ) { Text(stringResource(R.string.unlock)) }
            }
        },
        dismissButton = {
            if (!isChecking) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier.testTag(UiAutomationIds.READER_CANCEL_ACTION),
                ) { Text(stringResource(R.string.cancel)) }
            }
        },
    )
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun TimestampSettingsRow(timestampAuthorityRepository: TimestampAuthorityRepository?) {
    TimestampAuthoritySettingsHarness(
        repository = timestampAuthorityRepository,
        launcher = { onOpen ->
            NavigationGroup {
                NavigationRow(
                    icon = Icons.Outlined.Settings,
                    label = stringResource(R.string.timestamp_authorities),
                    tag = UiAutomationIds.TIMESTAMP_SETTINGS_ACTION,
                    onClick = onOpen,
                )
            }
        },
    )
}

internal val Pin1InputTransformation =
    InputTransformation {
        if (!Pin1Submission.acceptsEntry(asCharSequence())) {
            revertAllChanges()
        }
    }

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun NfcCard(
    snapshot: NfcReaderSnapshot,
    onOpenNfcSettings: () -> Unit,
    onConnect: (CanSubmission?, Pin1Submission) -> Unit,
    onForgetPrimedCard: () -> Unit,
) {
    val statusColor =
        when (snapshot.status) {
            NfcReaderStatus.CARD_RECOGNIZED -> successStatusColor()

            NfcReaderStatus.CARD_READY -> successStatusColor()

            NfcReaderStatus.CARD_NOT_SUPPORTED -> MaterialTheme.colorScheme.error

            NfcReaderStatus.WRONG_CAN -> MaterialTheme.colorScheme.error

            NfcReaderStatus.TRANSPORT_ERROR -> MaterialTheme.colorScheme.error

            NfcReaderStatus.TURNED_OFF -> permissionStatusColor()

            NfcReaderStatus.CHECKING -> MaterialTheme.colorScheme.primary

            NfcReaderStatus.CONNECTING -> MaterialTheme.colorScheme.primary

            NfcReaderStatus.WAITING_FOR_CARD,
            NfcReaderStatus.NOT_AVAILABLE,
            NfcReaderStatus.ACTIVATION_REQUIRED,
            -> MaterialTheme.colorScheme.onSurfaceVariant
        }
    val statusTitle =
        when (snapshot.status) {
            NfcReaderStatus.WAITING_FOR_CARD -> {
                stringResource(R.string.ready)
            }

            NfcReaderStatus.CHECKING,
            NfcReaderStatus.CONNECTING,
            -> {
                stringResource(R.string.checking)
            }

            NfcReaderStatus.CARD_RECOGNIZED -> {
                stringResource(R.string.card_recognized)
            }

            NfcReaderStatus.CARD_READY -> {
                stringResource(R.string.ready)
            }

            NfcReaderStatus.WRONG_CAN -> {
                stringResource(R.string.wrong_can)
            }

            NfcReaderStatus.CARD_NOT_SUPPORTED -> {
                stringResource(R.string.card_not_supported)
            }

            NfcReaderStatus.TRANSPORT_ERROR -> {
                stringResource(R.string.error)
            }

            NfcReaderStatus.TURNED_OFF,
            NfcReaderStatus.NOT_AVAILABLE,
            NfcReaderStatus.ACTIVATION_REQUIRED,
            -> {
                stringResource(R.string.off)
            }
        }

    Card(
        modifier =
            Modifier
                .fillMaxWidth()
                .testTag(UiAutomationIds.NFC_CARD),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = CARD_ELEVATION),
        shape = RoundedCornerShape(AppLayout.cardRadius),
    ) {
        Column(
            modifier = Modifier.padding(AppLayout.contentPadding),
            verticalArrangement = Arrangement.spacedBy(AppLayout.rowGap),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(AppLayout.rowGap),
            ) {
                Box(
                    modifier =
                        Modifier
                            .size(AppLayout.indicatorSize)
                            .background(statusColor, CircleShape),
                )
                Column {
                    Text(
                        text = stringResource(R.string.nfc),
                        fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        text = statusTitle,
                        color = statusColor,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }

            if (snapshot.isPrimed) {
                NfcPrimedRow(onForgetPrimedCard = onForgetPrimedCard)
            }

            // Collect the credentials needed to unlock: the access
            // number and PIN1 together, or PIN1 alone once minted.
            if (
                snapshot.status == NfcReaderStatus.CARD_RECOGNIZED ||
                snapshot.status == NfcReaderStatus.WRONG_CAN ||
                snapshot.status == NfcReaderStatus.TRANSPORT_ERROR
            ) {
                NfcCredentialEntry(
                    // PIN 1 alone opens a kept card and any organization card.
                    isPrimed = snapshot.isPrimed || snapshot.cardKind == NfcCardKind.ORGANIZATION,
                    onConnect = onConnect,
                )
            }

            if (snapshot.status == NfcReaderStatus.CARD_READY) {
                HorizontalDivider()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.card),
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    Text(
                        text = stringResource(R.string.present),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyLarge,
                    )
                }
            }

            if (snapshot.status == NfcReaderStatus.TURNED_OFF) {
                Button(
                    onClick = onOpenNfcSettings,
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .testTag(UiAutomationIds.NFC_ACTION),
                ) {
                    Text(stringResource(R.string.turn_on))
                }
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun NfcPrimedRow(onForgetPrimedCard: () -> Unit) {
    HorizontalDivider()
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(AppLayout.rowGap),
    ) {
        Text(
            text = stringResource(R.string.card_primed),
            color = successStatusColor(),
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(WEIGHT_FILL),
        )
        Button(
            onClick = onForgetPrimedCard,
            modifier = Modifier.testTag(UiAutomationIds.NFC_FORGET_ACTION),
        ) {
            Text(stringResource(R.string.forget))
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun NfcCredentialEntry(
    isPrimed: Boolean,
    onConnect: (CanSubmission?, Pin1Submission) -> Unit,
) {
    val canState = remember { TextFieldState() }
    val pinState = remember { TextFieldState() }
    DisposableEffect(canState, pinState) {
        onDispose {
            canState.clearText()
            pinState.clearText()
        }
    }
    val canReady = isPrimed || canEntryReady(canState.text)
    val pinReady = Pin1Submission.isComplete(pinState.text)
    val submit = {
        if (canReady && pinReady) {
            val can =
                if (isPrimed) {
                    null
                } else {
                    CanSessionStore.remember(canState.text)
                    canEntrySubmission(canState.text)
                }
            val pin1 = Pin1Submission.from(pinState.text)
            pinState.clearText()
            onConnect(can, pin1)
        }
        Unit
    }

    if (!isPrimed) {
        CanField(
            state = canState,
            testTag = UiAutomationIds.NFC_CAN_FIELD,
            modifier = Modifier.fillMaxWidth(),
            imeAction = ImeAction.Next,
        )
    }
    SecretField(
        state = pinState,
        testTag = UiAutomationIds.NFC_PIN1_FIELD,
        modifier = Modifier.fillMaxWidth(),
        label = stringResource(R.string.pin1),
        inputTransformation = Pin1InputTransformation,
        imeAction = ImeAction.Done,
        onKeyboardAction = { submit() },
    )
    Button(
        onClick = submit,
        modifier =
            Modifier
                .fillMaxWidth()
                .testTag(UiAutomationIds.NFC_CONNECT_ACTION),
        enabled = canReady && pinReady,
    ) {
        Text(
            stringResource(
                if (isPrimed) {
                    R.string.unlock
                } else {
                    R.string.sign_in
                },
            ),
        )
    }
}

@Composable
private fun readerStatusColor(status: ReaderConnectionStatus): Color =
    when (status) {
        ReaderConnectionStatus.READY -> successStatusColor()
        ReaderConnectionStatus.PERMISSION_REQUEST_FAILED -> MaterialTheme.colorScheme.error
        ReaderConnectionStatus.CARD_ERROR -> MaterialTheme.colorScheme.error
        ReaderConnectionStatus.TRANSPORT_ERROR -> MaterialTheme.colorScheme.error
        ReaderConnectionStatus.PERMISSION_REQUIRED -> permissionStatusColor()
        ReaderConnectionStatus.CHECKING -> MaterialTheme.colorScheme.primary
        ReaderConnectionStatus.NOT_CONNECTED -> MaterialTheme.colorScheme.onSurfaceVariant
        ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED -> permissionStatusColor()
        ReaderConnectionStatus.WRONG_ACCESS_NUMBER -> MaterialTheme.colorScheme.error
        ReaderConnectionStatus.ACTIVATION_REQUIRED -> successStatusColor()
    }

@Composable
private fun readerStatusTitle(status: ReaderConnectionStatus): String =
    when (status) {
        ReaderConnectionStatus.READY -> {
            stringResource(R.string.ready)
        }

        ReaderConnectionStatus.PERMISSION_REQUIRED -> {
            stringResource(R.string.permission_required)
        }

        ReaderConnectionStatus.PERMISSION_REQUEST_FAILED -> {
            stringResource(R.string.access_failed)
        }

        ReaderConnectionStatus.CARD_ERROR -> {
            stringResource(R.string.error)
        }

        ReaderConnectionStatus.TRANSPORT_ERROR -> {
            stringResource(R.string.error)
        }

        ReaderConnectionStatus.CHECKING -> {
            stringResource(R.string.checking)
        }

        ReaderConnectionStatus.NOT_CONNECTED -> {
            stringResource(R.string.not_connected)
        }

        ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED -> {
            stringResource(R.string.access_number_required)
        }

        ReaderConnectionStatus.WRONG_ACCESS_NUMBER -> {
            stringResource(R.string.wrong_can)
        }

        ReaderConnectionStatus.ACTIVATION_REQUIRED -> {
            stringResource(R.string.ready)
        }
    }

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun ReaderCard(
    snapshot: UsbReaderSnapshot,
    onRequestPermission: () -> Unit,
    onConnect: (CanSubmission) -> Unit,
) {
    // A verified travel read resolves a previous wrong-CAN indication without opening an eID.
    val displayStatus = if (snapshot.showsTravelDocument) ReaderConnectionStatus.READY else snapshot.status
    val statusColor = readerStatusColor(displayStatus)
    val statusTitle = readerStatusTitle(displayStatus)

    Card(
        modifier =
            Modifier
                .fillMaxWidth()
                .testTag(UiAutomationIds.READER_CARD),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = CARD_ELEVATION),
        shape = RoundedCornerShape(AppLayout.cardRadius),
    ) {
        Column(
            modifier = Modifier.padding(AppLayout.contentPadding),
            verticalArrangement = Arrangement.spacedBy(AppLayout.rowGap),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(AppLayout.rowGap),
            ) {
                Box(
                    modifier =
                        Modifier
                            .size(AppLayout.indicatorSize)
                            .background(statusColor, CircleShape),
                )
                Column {
                    Text(
                        text = stringResource(R.string.usb_reader),
                        fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.titleLarge,
                    )
                    Text(
                        text = statusTitle,
                        color = statusColor,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }

            if (
                snapshot.status == ReaderConnectionStatus.READY &&
                snapshot.cardPresence != null
            ) {
                HorizontalDivider()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = stringResource(R.string.card),
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    Text(
                        text =
                            when (snapshot.cardPresence) {
                                CardPresence.PRESENT -> {
                                    stringResource(R.string.present)
                                }

                                CardPresence.NOT_PRESENT -> {
                                    stringResource(R.string.not_present)
                                }
                            },
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyLarge,
                    )
                }
            }

            if (
                snapshot.status == ReaderConnectionStatus.PERMISSION_REQUIRED ||
                snapshot.status == ReaderConnectionStatus.PERMISSION_REQUEST_FAILED ||
                snapshot.status == ReaderConnectionStatus.CARD_ERROR ||
                snapshot.status == ReaderConnectionStatus.TRANSPORT_ERROR
            ) {
                Button(
                    onClick = onRequestPermission,
                    modifier =
                        Modifier
                            .fillMaxWidth()
                            .testTag(UiAutomationIds.READER_ACTION),
                ) {
                    Text(
                        if (snapshot.status == ReaderConnectionStatus.TRANSPORT_ERROR) {
                            stringResource(R.string.retry)
                        } else {
                            stringResource(R.string.allow)
                        },
                    )
                }
            }

            if (snapshot.requestsAccess && !snapshot.accessKnown) {
                HorizontalDivider()
                ReaderCanEntry(status = snapshot.status, onConnect = onConnect)
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun ReaderCanEntry(
    status: ReaderConnectionStatus,
    onConnect: (CanSubmission) -> Unit,
) {
    val canState = remember { TextFieldState() }
    LaunchedEffect(status) {
        if (status == ReaderConnectionStatus.WRONG_ACCESS_NUMBER) {
            canState.clearText()
        }
    }
    val canReady = canEntryReady(canState.text)

    val submit = {
        canEntrySubmission(canState.text)?.let { can ->
            fi.refineid.android.core.CanSessionStore
                .remember(can)
            onConnect(can)
        }
        Unit
    }
    CanField(
        state = canState,
        testTag = UiAutomationIds.READER_CAN_FIELD,
        modifier = Modifier.fillMaxWidth(),
        onKeyboardAction = { submit() },
    )
    Button(
        onClick = submit,
        modifier =
            Modifier
                .fillMaxWidth()
                .testTag(UiAutomationIds.READER_CONNECT_ACTION),
        enabled = canReady,
    ) {
        Text(stringResource(R.string.unlock))
    }
}

private const val WEIGHT_FILL = 1F

private val CARD_ELEVATION = 0.dp
