// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Handler
import android.os.Looper
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.AuthenticationSigningInputMode
import fi.refineid.android.core.CanSessionStore
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementService
import fi.refineid.android.core.CertificateHolderName
import fi.refineid.android.core.ForegroundDocumentRead
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeContactlessOpenResult
import fi.refineid.android.core.NativeCore
import fi.refineid.android.core.NativePin1Preflight
import fi.refineid.android.core.NativePin1PreflightResult
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin1VerificationResult
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.QualifiedCardService
import fi.refineid.android.core.QueuedCardManagementService
import fi.refineid.android.core.QueuedQualifiedCardService
import fi.refineid.android.core.TravelReadFailure
import fi.refineid.android.core.WebEidCommandGuard
import fi.refineid.android.core.readOnOwnerThread
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.nfc.MeteredSessionOps
import fi.refineid.android.nfc.NfcOperationProgress
import fi.refineid.android.rapp.RappCardRead
import fi.refineid.android.rapp.RappSigningEvidence
import fi.refineid.android.usb.ccid.CcidSessionOpenResult
import fi.refineid.android.usb.ccid.CcidUsbSession
import fi.refineid.android.usb.ccid.CcidUsbSessionOpener
import fi.refineid.android.usb.ccid.UsbCardSlot
import fi.refineid.android.usb.ccid.UsbContactlessProgress
import fi.refineid.android.usb.ccid.UsbTravelAccess
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import kotlin.coroutines.resume

internal enum class ReaderConnectionStatus {
    NOT_CONNECTED,
    PERMISSION_REQUIRED,
    CHECKING,
    READY,
    PERMISSION_REQUEST_FAILED,
    CARD_ERROR,
    TRANSPORT_ERROR,

    /** A contactless card sits on the reader; PACE needs the access number. */
    ACCESS_NUMBER_REQUIRED,

    /** The entered access number did not open the contactless card. */
    WRONG_ACCESS_NUMBER,

    /** The card sits on the reader and requires factory activation. */
    ACTIVATION_REQUIRED,
}

internal enum class CardPresence {
    PRESENT,
    NOT_PRESENT,
}

internal enum class AuthenticationStatus {
    IDLE,
    SIGNING,
    SUCCEEDED,
    WRONG_PIN,
    PIN_LOCKED,
    REFUSED,
    ERROR,
}

internal data class UsbReaderInfo(
    val deviceId: Int,
    val name: String,
    val isSelected: Boolean = false,
    val hasPermission: Boolean = false,
    val cardPresence: CardPresence? = null,
    val holderName: String? = null,
    val isActivationRequired: Boolean = false,
)

internal data class UsbReaderSnapshot(
    val status: ReaderConnectionStatus = ReaderConnectionStatus.NOT_CONNECTED,
    val cardPresence: CardPresence? = null,
    val authenticationStatus: AuthenticationStatus = AuthenticationStatus.IDLE,
    val holderName: String? = null,
    val cardDetails: PersonCardDetails? = null,
    val pin2RequiresChangeBeforeSigning: Boolean = false,
    val referenceScheme: NativePinReferenceScheme? = null,
    val awaitingActivationWithCan: Boolean = false,
    val accessKnown: Boolean = false,
    val availableReaders: List<UsbReaderInfo> = emptyList(),
) {
    val confirmedEmpty: Boolean
        get() = status == ReaderConnectionStatus.READY && cardPresence == CardPresence.NOT_PRESENT
}

@Suppress("TooManyFunctions")
internal class UsbReaderController(
    context: Context,
    private val invalidatePin: () -> Unit,
) : AuthenticationCardService {
    private val applicationContext = context.applicationContext
    private val usbManager =
        requireNotNull(applicationContext.getSystemService(UsbManager::class.java))
    private val permissionAction =
        applicationContext.packageName + ".action.USB_PERMISSION"
    private val ccidSessionOpener =
        CcidUsbSessionOpener(
            usbManager = usbManager,
        )
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    private val stateListeners = linkedSetOf<(UsbReaderSnapshot) -> Unit>()

    @Volatile
    private var isStarted = false
    private var selectedDevice: UsbDevice? = null
    private var preferredDeviceId: Int? = null

    @Volatile
    private var latestSnapshot = UsbReaderSnapshot()

    @Volatile
    private var probeGeneration = 0

    // Only the main thread starts probes. A reader may repeat its insertion report on every open.
    private var replacementProbe: Int? = null

    /** The reader whose permission request from this app is on screen; null while none is. */
    private var permissionRequestDeviceId: Int? = null

    private val cardPresencePollRunnable: Runnable =
        Runnable {
            if (isStarted) {
                val device = selectedDevice
                if (device != null && usbManager.hasPermission(device)) {
                    if (latestSnapshot.authenticationStatus == AuthenticationStatus.SIGNING) {
                        mainHandler.postDelayed(cardPresencePollRunnable, CARD_POLL_INTERVAL_MILLISECONDS)
                        return@Runnable
                    }
                    if (latestSnapshot.cardPresence != CardPresence.PRESENT) {
                        beginSessionOpen(device, probeGeneration, backgroundPoll = latestSnapshot.confirmedEmpty)
                    } else if (!monitorsRemoval) {
                        checkCardPresence(device, probeGeneration)
                    }
                }
            }
        }

    @Volatile
    private var cardSlot: UsbCardSlot? = null
    private val travelSlot get() = cardSlot?.travel
    val hasTravelAccess: Boolean get() = travelSlot?.available == true
    val hasStandaloneTravelAccess: Boolean get() = travelSlot?.standaloneAvailable == true
    val monitorsRemoval: Boolean get() = travelSlot?.monitorsRemoval == true

    /** Local document pages can retry a rejected CAN, but never follow an insertion change. */
    fun captureDocumentInsertion(): () -> Boolean = cardSlot?.capture() ?: { false }

    /** A removal interrupt or explicit forget permanently retires this exact checkout. */
    fun travelContinuity(): () -> Boolean {
        val slot = travelSlot ?: return { false }
        val proof = slot.checkout()
        return { travelSlot === slot && proof.live() }
    }

    fun forgetTravelAccess() {
        checkMainThread()
        travelSlot?.clear()
        publishAccessChange()
    }

    private fun publishAccessChange() {
        if (isStarted && latestSnapshot.cardPresence == CardPresence.PRESENT &&
            latestSnapshot.accessKnown != hasTravelAccess
        ) {
            publish(latestSnapshot)
        }
    }

    // Worker-thread confined. Main-thread state never owns a USB connection.
    private var activeSession: CcidUsbSession? = null
    private var padOperations: MeteredSessionOps<CcidUsbSession>? = null
    private val pad = UsbContactlessProgress()
    val contactlessProgress = pad.worker.frames

    internal val qualifiedCardService: QualifiedCardService =
        QueuedQualifiedCardService(
            worker = ioExecutor,
            postResult = { mainHandler.post(it) },
            isReady = {
                isStarted &&
                    latestSnapshot.status == ReaderConnectionStatus.READY &&
                    latestSnapshot.cardPresence == CardPresence.PRESENT
            },
            currentGeneration = { probeGeneration },
            isCurrentGeneration = { generation ->
                isStarted && generation == probeGeneration
            },
            activeSession = { padOperations ?: activeSession },
        )

    internal val cardManagementService: CardManagementService =
        QueuedCardManagementService(
            worker = ioExecutor,
            postResult = { mainHandler.post(it) },
            isReady = {
                isStarted &&
                    (
                        latestSnapshot.status == ReaderConnectionStatus.READY ||
                            latestSnapshot.status == ReaderConnectionStatus.ACTIVATION_REQUIRED
                    ) &&
                    latestSnapshot.cardPresence == CardPresence.PRESENT
            },
            currentGeneration = { probeGeneration },
            isCurrentGeneration = { generation ->
                isStarted && generation == probeGeneration
            },
            onPin2Updated = { if (isCardReady) publish(latestSnapshot) },
            activeSession = { padOperations ?: activeSession },
        )

    private val permissionReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                if (intent?.action == permissionAction) {
                    // The request's PendingIntent is immutable, so the system
                    // adds no grant extra; the manager answers for the reader.
                    val requested = permissionRequestDeviceId
                    permissionRequestDeviceId = null
                    AppTrace.usbPermissionResult(
                        isGranted =
                            usbManager.deviceList.values.any { device ->
                                device.deviceId == requested && usbManager.hasPermission(device)
                            },
                    )
                    refresh(ReaderRefreshCause.PERMISSION_ANSWERED)
                }
            }
        }

    private val usbEventReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                when (intent?.action) {
                    UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                        AppTrace.usbDeviceAttached()
                        refresh(ReaderRefreshCause.DEVICE_ATTACHED)
                    }

                    UsbManager.ACTION_USB_DEVICE_DETACHED -> {
                        AppTrace.usbDeviceDetached()
                        refresh(ReaderRefreshCause.DEVICE_DETACHED)
                    }
                }
            }
        }

    fun start() {
        if (isStarted) {
            AppTrace.usbControllerStartIgnored()
            return
        }

        applicationContext.registerReceiver(
            permissionReceiver,
            IntentFilter(permissionAction),
            Context.RECEIVER_NOT_EXPORTED,
        )

        val usbEventFilter =
            IntentFilter().apply {
                addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
                addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
            }
        applicationContext.registerReceiver(
            usbEventReceiver,
            usbEventFilter,
            Context.RECEIVER_EXPORTED,
        )

        isStarted = true
        AppTrace.usbControllerStarted()
        refresh(ReaderRefreshCause.CONTROLLER_STARTED)
    }

    fun addStateListener(listener: (UsbReaderSnapshot) -> Unit) {
        checkMainThread()
        stateListeners += listener
        listener(latestSnapshot)
    }

    fun removeStateListener(listener: (UsbReaderSnapshot) -> Unit) {
        checkMainThread()
        stateListeners -= listener
    }

    internal val authenticationSessionGeneration: Int get() = probeGeneration

    val snapshot: UsbReaderSnapshot
        get() = latestSnapshot

    override fun capturePresence(): () -> Boolean {
        val present = cardSlot?.capture() ?: return { false }
        return { isCardReady && present() }
    }

    override val hasLiveCard: Boolean get() = isCardReady && cardSlot?.continuous == true

    val isCardReady: Boolean
        get() =
            isStarted &&
                latestSnapshot.status == ReaderConnectionStatus.READY &&
                latestSnapshot.cardPresence == CardPresence.PRESENT

    suspend fun awaitCardReady(timeoutMs: Long = 30_000L): Boolean {
        if (isCardReady) {
            return true
        }
        val storedCan = CanSessionStore.copySubmission()
        if (
            storedCan != null &&
            (
                latestSnapshot.status == ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED ||
                    latestSnapshot.status == ReaderConnectionStatus.WRONG_ACCESS_NUMBER
            )
        ) {
            mainHandler.post {
                connect(storedCan)
            }
        } else {
            storedCan?.close()
        }
        return withTimeoutOrNull(timeoutMs) {
            suspendCancellableCoroutine { continuation ->
                lateinit var listener: (UsbReaderSnapshot) -> Unit
                listener = { snapshot ->
                    if (
                        isStarted &&
                        snapshot.status == ReaderConnectionStatus.READY &&
                        snapshot.cardPresence == CardPresence.PRESENT &&
                        continuation.isActive
                    ) {
                        removeStateListener(listener)
                        continuation.resume(true)
                    }
                }
                mainHandler.post { addStateListener(listener) }
                continuation.invokeOnCancellation {
                    mainHandler.post { removeStateListener(listener) }
                }
            }
        } ?: false
    }

    fun stop() {
        if (!isStarted) {
            AppTrace.usbControllerStopIgnored()
            return
        }

        applicationContext.unregisterReceiver(permissionReceiver)
        applicationContext.unregisterReceiver(usbEventReceiver)
        isStarted = false
        mainHandler.removeCallbacks(cardPresencePollRunnable)
        advanceGeneration()
        ioExecutor.execute(::closeActiveSession)
        ioExecutor.shutdown()
        AppTrace.usbControllerStopped()
    }

    fun setPin2RequiresChangeBeforeSigning(
        required: Boolean,
        expectedGeneration: Int? = null,
    ) {
        checkMainThread()
        if (
            !isCardReady ||
            (expectedGeneration != null && expectedGeneration != probeGeneration) ||
            latestSnapshot.pin2RequiresChangeBeforeSigning == required
        ) {
            return
        }
        publish(latestSnapshot.copy(pin2RequiresChangeBeforeSigning = required))
    }

    fun selectDevice(deviceId: Int) {
        checkMainThread()
        if (preferredDeviceId == deviceId && selectedDevice?.deviceId == deviceId) {
            return
        }
        preferredDeviceId = deviceId
        refresh(ReaderRefreshCause.READER_SELECTED)
    }

    fun invalidateAuthenticationSession() {
        checkMainThread()
        advanceGeneration()
        val generation = probeGeneration
        mainHandler.removeCallbacks(cardPresencePollRunnable)
        ioExecutor.execute {
            closeActiveSession()
            mainHandler.post {
                if (isStarted && generation == probeGeneration) publish(latestSnapshot)
            }
        }
        publish(
            latestSnapshot.withoutAuthentication(
                if (selectedDevice == null) latestSnapshot.status else ReaderConnectionStatus.CARD_ERROR,
            ),
        )
    }

    /**
     * Looks at the attached readers again and opens the selected one's card
     * session. A reader the app may not use yet is published as needing
     * permission; the app asks for it only when [cause] allows
     * ([shouldRequestReaderPermission]).
     */
    fun refresh(cause: ReaderRefreshCause) {
        if (!isStarted) {
            AppTrace.usbRefreshIgnored()
            return
        }
        val previousDeviceId = selectedDevice?.deviceId
        val devices = usbManager.deviceList.values.toList()
        val descriptors = devices.map { device -> device.toDescriptor() }
        val allMatches = CcidReaderClassifier.classifyAll(descriptors)
        val ccidDevices = devices.filter { dev -> allMatches.any { it.deviceId == dev.deviceId } }
        val match = CcidReaderClassifier.selectPreferred(descriptors, preferredDeviceId)
        selectedDevice = ccidDevices.firstOrNull { it.deviceId == match?.deviceId }
        if (ccidDevices.none { it.deviceId == permissionRequestDeviceId }) {
            permissionRequestDeviceId = null
        }

        val device = selectedDevice
        AppTrace.usbReadersRefreshed(
            cause = cause,
            deviceCount = devices.size,
            hasCcidReader = match != null && device != null,
            hasPermission = device?.let(usbManager::hasPermission),
        )
        if (device != null &&
            match != null &&
            usbManager.hasPermission(device) &&
            shouldKeepSessionOnRefresh(
                previousDeviceId = previousDeviceId,
                deviceId = device.deviceId,
                status = latestSnapshot.status,
                cardPresence = latestSnapshot.cardPresence,
                hasSession = activeSession != null,
            )
        ) {
            AppTrace.usbRefreshSessionKept()
            publish(latestSnapshot.copy(availableReaders = emptyList()))
            return
        }
        advanceGeneration()
        publish(
            when {
                device == null || match == null -> {
                    closeActiveSessionAsync()
                    UsbReaderSnapshot()
                }

                usbManager.hasPermission(device) -> {
                    beginSessionOpen(device, probeGeneration)
                    return
                }

                else -> {
                    closeActiveSessionAsync()
                    if (
                        shouldRequestReaderPermission(
                            cause = cause,
                            requestOutstanding = permissionRequestDeviceId == device.deviceId,
                        )
                    ) {
                        askPermission(device)
                    }
                    UsbReaderSnapshot(
                        status = ReaderConnectionStatus.PERMISSION_REQUIRED,
                    )
                }
            },
        )
    }

    /** Asks the holder for access to the selected reader, at the holder's request. */
    fun requestPermission() {
        val device =
            selectedDevice
                ?: run {
                    AppTrace.usbPermissionRequestWithoutReader()
                    return
                }
        if (usbManager.hasPermission(device)) {
            AppTrace.usbPermissionAlreadyGranted()
            refresh(ReaderRefreshCause.READER_SELECTED)
            return
        }
        if (permissionRequestDeviceId == device.deviceId) {
            AppTrace.usbPermissionRequestOutstanding()
            return
        }
        askPermission(device)
    }

    /** Puts the system's permission dialog for [device] on screen; its answer arrives at [permissionReceiver]. */
    private fun askPermission(device: UsbDevice) {
        val permissionIntent =
            Intent(permissionAction).setPackage(applicationContext.packageName)
        val pendingIntent =
            PendingIntent.getBroadcast(
                applicationContext,
                USB_PERMISSION_REQUEST_CODE,
                permissionIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )

        try {
            AppTrace.usbPermissionRequested()
            usbManager.requestPermission(device, pendingIntent)
            permissionRequestDeviceId = device.deviceId
        } catch (_: SecurityException) {
            AppTrace.usbPermissionRequestFailed()
            publish(
                latestSnapshot.copy(
                    status = ReaderConnectionStatus.PERMISSION_REQUEST_FAILED,
                ),
            )
        }
    }

    fun authenticate(pin1: Pin1Submission) {
        if (
            !isStarted ||
            latestSnapshot.status != ReaderConnectionStatus.READY ||
            latestSnapshot.cardPresence != CardPresence.PRESENT
        ) {
            pin1.close()
            AppTrace.authenticationRequestIgnored()
            return
        }
        val generation = probeGeneration
        publish(
            latestSnapshot.copy(
                authenticationStatus = AuthenticationStatus.SIGNING,
            ),
        )
        AppTrace.authenticationRequestStarted()
        ioExecutor.execute {
            if (!isStarted || generation != probeGeneration) {
                pin1.close()
                return@execute
            }
            val message = DIAGNOSTIC_AUTHENTICATION_MESSAGE.encodeToByteArray()
            val result =
                pad.observe(succeeded = { it is AuthenticationSignResult.Success }) {
                    activeSession?.authenticateAndSignWithDiagnosticAlgorithm(
                        pin1 = pin1,
                        message = message,
                    )
                } ?: run {
                    pin1.close()
                    AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
                }
            message.fill(0)
            val status = result.toAuthenticationStatus()
            if (result is AuthenticationSignResult.Success) {
                result.signature.close()
            }
            AppTrace.authenticationRequestCompleted(status)
            mainHandler.post {
                if (isStarted && generation == probeGeneration) {
                    publish(
                        latestSnapshot.copy(
                            authenticationStatus = status,
                        ),
                    )
                }
            }
        }
    }

    /**
     * Run PACE with the entered access number on the held contactless
     * session, opening the card once. On success the session is retained
     * under secure messaging so the browser and diagnostic signs reuse it
     * without a second handshake; a wrong access number stays on the CAN
     * prompt for retry.
     */
    fun connect(can: CanSubmission) = connect(can, null)

    fun readDocument(read: ForegroundDocumentRead) {
        val entry = read.take() ?: return
        connect(entry, read)
    }

    private fun connect(
        can: CanSubmission,
        read: ForegroundDocumentRead?,
    ) {
        val cardAwaitsAccessNumber =
            latestSnapshot.status == ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED ||
                latestSnapshot.status == ReaderConnectionStatus.WRONG_ACCESS_NUMBER
        if (travelReserved || remoteTravelReserved || !isStarted || !cardAwaitsAccessNumber) {
            can.close()
            read?.finish(null)
            AppTrace.usbContactlessConnectIgnored()
            return
        }
        // An identity already read on this session stays valid even when
        // the PACE pass fails; only a card change may replace it.
        val previousHolderName = latestSnapshot.holderName
        val previousCardDetails = latestSnapshot.cardDetails
        val generation = probeGeneration
        val access = travelSlot?.checkout()
        publish(
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.CHECKING,
                cardPresence = CardPresence.PRESENT,
            ),
        )
        AppTrace.usbContactlessConnectStarted()
        ioExecutor.execute {
            if (!isStarted || generation != probeGeneration) {
                can.close()
                mainHandler.post { read?.finish(null) }
                return@execute
            }
            val canBytes = can.transfer()
            val candidate = canBytes.copyOf()
            val session = activeSession
            val (result, snapshot) =
                pad.open(session, canBytes, read, previousHolderName, previousCardDetails)
            if (result is NativeContactlessOpenResult.Passport) {
                publishPassport(result, read, generation, access, candidate)
                return@execute
            }
            checkNotNull(snapshot)
            AppTrace.usbContactlessConnectCompleted(
                result is NativeContactlessOpenResult.Success ||
                    result is NativeContactlessOpenResult.ActivationRequired,
            )
            mainHandler.post {
                try {
                    if (isStarted && generation == probeGeneration) {
                        if (read?.observer?.isLive() == false) {
                            ioExecutor.execute { if (session === activeSession) closeActiveSession() }
                            refresh(ReaderRefreshCause.CONTROLLER_STARTED)
                        } else {
                            rememberIdentityAccess(result, candidate, access)
                            publish(snapshot)
                        }
                    }
                } finally {
                    candidate.fill(0)
                    read?.finish(null)
                }
            }
        }
    }

    private fun publishPassport(
        result: NativeContactlessOpenResult.Passport,
        read: ForegroundDocumentRead?,
        generation: Int,
        access: UsbTravelAccess.Read?,
        candidate: ByteArray,
    ) {
        mainHandler.post {
            val current = isStarted && generation == probeGeneration
            result.deliver(read, if (current) access else null, candidate)
            if (current) publish(UsbReaderSnapshot(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED, CardPresence.PRESENT))
        }
    }

    @Volatile
    var travelReserved: Boolean = false
        set(value) {
            field = value
            if (value) pad.clear()
        }

    @Volatile
    var remoteTravelReserved: Boolean = false
        set(value) {
            field = value
            if (value) pad.clear()
        }

    fun travel(scan: fi.refineid.android.core.TravelScan) {
        checkMainThread()
        val generation = probeGeneration
        val access = travelSlot?.checkout()
        ioExecutor.execute {
            fun current() = isStarted && generation == probeGeneration
            val session = activeSession
            when {
                !current() || access?.live() == false -> {
                    scan.unavailable(TravelReadFailure.RETIRED)
                }

                access == null || session?.isCardPresent() != true -> {
                    access?.reject()
                    scan.unavailable(TravelReadFailure.NO_SLOT)
                }

                else -> {
                    session.travel(scan, access, ::current)
                }
            }
            mainHandler.post { if (current()) publishAccessChange() }
        }
    }

    /** Copies the public leaf while preserving session thread confinement. */
    override fun requestAuthenticationCertificate(onResult: (NativeAuthenticationCertificate?) -> Unit) {
        val generation = probeGeneration
        readOnOwnerThread(ioExecutor, mainHandler, {
            servesReads(generation)
        }, { activeSession }, NativeAuthenticationCertificate::close, onResult) {
            it?.copyAuthenticationCertificate()
        }
    }

    /** The health and qualified leaf belong to one uninterrupted insertion. */
    internal suspend fun signingEvidence(): RappSigningEvidence {
        val generation = probeGeneration
        val result = CompletableDeferred<RappSigningEvidence?>()
        val observation = UsbContactlessProgress.Observation()
        readOnOwnerThread(ioExecutor, mainHandler, {
            servesReads(generation)
        }, { activeSession }, {}, { value: RappSigningEvidence? -> result.complete(value) }) { session ->
            session?.let { card ->
                pad.observe(
                    live = { result.isActive },
                    observation = observation,
                    succeeded = { it.qualified != null },
                ) {
                    val health = card.probeCredentialHealth(readPinLengths = false)
                    RappSigningEvidence.read(health, card::readQualifiedCertificate)
                }
            }
        }
        return try {
            withTimeoutOrNull(RappCardRead.TIMEOUT_MS) { result.await() } ?: RappSigningEvidence.unavailable()
        } finally {
            // A timeout retires only this observation. Let any card command in flight finish.
            if (!result.isCompleted) observation.cancel()
            result.cancel()
        }
    }

    override fun requestPin1Preflight(onResult: (NativePin1Preflight?) -> Unit) {
        val generation = probeGeneration
        readOnOwnerThread(ioExecutor, mainHandler, {
            servesReads(generation)
        }, { activeSession }, {}, onResult) {
            (it?.cachePin1Preflight() as? NativePin1PreflightResult.Success)?.preflight
        }
    }

    override fun requestPin1AttemptsLeft(onResult: (PinRetries?) -> Unit) {
        val generation = probeGeneration
        readOnOwnerThread(ioExecutor, mainHandler, {
            servesReads(generation)
        }, { activeSession }, {}, onResult) { it?.pin1AttemptsLeft() }
    }

    /** Whether the ready card session of [generation] is still the one being served. */
    private fun servesReads(generation: Int): Boolean =
        isStarted &&
            generation == probeGeneration &&
            latestSnapshot.status == ReaderConnectionStatus.READY &&
            latestSnapshot.cardPresence == CardPresence.PRESENT

    override fun verifyAuthenticationPin(
        pin1: Pin1Submission,
        expectedGeneration: Int?,
    ): fi.refineid.android.core.Pin1Verification =
        fi.refineid.android.core.verifyQueuedPin1(
            pin1,
            ioExecutor,
            { isCardReady && pin1.isLive() },
            { probeGeneration },
            expectedGeneration ?: probeGeneration,
        ) { submission ->
            pad.observe(succeeded = { it?.result == Pin1VerificationResult.VERIFIED }) {
                activeSession?.verifyAuthenticationPin(submission)
            }
        }

    /** Blocks a browser crypto worker while one card operation runs on the USB owner thread. */
    override fun signAuthenticationMessage(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        message: ByteArray,
    ): AuthenticationSignResult =
        signAuthenticationInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.MESSAGE,
            pin1 = pin1,
            input = message,
        )

    override fun signAuthenticationDigest(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        digest: ByteArray,
    ): AuthenticationSignResult =
        signAuthenticationInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.PREHASHED,
            pin1 = pin1,
            input = digest,
        )

    override fun signWebEid(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        boundDigest: ByteArray,
        isLive: () -> Boolean,
    ): AuthenticationSignResult =
        signAuthenticationInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.WEB_EID,
            pin1 = pin1,
            input = boundDigest,
            isLive = isLive,
        )

    private fun signAuthenticationInput(
        algorithm: AuthenticationSigningAlgorithm,
        inputMode: AuthenticationSigningInputMode,
        pin1: Pin1Submission,
        input: ByteArray,
        isLive: () -> Boolean = { true },
    ): AuthenticationSignResult {
        if (
            Looper.myLooper() == Looper.getMainLooper() ||
            !isStarted ||
            latestSnapshot.status != ReaderConnectionStatus.READY ||
            latestSnapshot.cardPresence != CardPresence.PRESENT
        ) {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
        }
        val generation = probeGeneration
        val completion = CompletableFuture<AuthenticationSignResult>()
        try {
            ioExecutor.execute {
                val result =
                    try {
                        if (isStarted && generation == probeGeneration && pin1.isLive() && isLive()) {
                            activeSession?.let { session ->
                                WebEidCommandGuard.during(inputMode, {
                                    isStarted && generation == probeGeneration &&
                                        isLive()
                                }, pin1) {
                                    pad.observe(succeeded = { it is AuthenticationSignResult.Success && isLive() }) {
                                        session.authenticateAndSignInput(
                                            algorithm = algorithm,
                                            inputMode = inputMode,
                                            pin1 = pin1,
                                            input = input,
                                        )
                                    }
                                }
                            } ?: run {
                                pin1.close()
                                AuthenticationSignResult.Failure(
                                    AuthenticationSignFailure.CARD_UNAVAILABLE,
                                )
                            }
                        } else {
                            pin1.close()
                            AuthenticationSignResult.Failure(
                                AuthenticationSignFailure.CARD_UNAVAILABLE,
                            )
                        }
                    } catch (_: RuntimeException) {
                        pin1.close()
                        AuthenticationSignResult.Failure(
                            AuthenticationSignFailure.BRIDGE_ERROR,
                        )
                    }
                completion.complete(result)
            }
        } catch (_: RejectedExecutionException) {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
        }
        return completion.awaitPreservingInterrupt()
    }

    private fun bindPad(
        session: CcidUsbSession,
        generation: Int,
    ) {
        pad.bind {
            isStarted && generation == probeGeneration && session.availableForProgress &&
                !travelReserved && !remoteTravelReserved
        }
        padOperations = MeteredSessionOps(session, pad.worker)
    }

    private fun beginSessionOpen(
        device: UsbDevice,
        generation: Int,
        backgroundPoll: Boolean = false,
    ) {
        mainHandler.removeCallbacks(cardPresencePollRunnable)
        AppTrace.usbSessionOpenStarted()
        // An empty-slot poll does not interrupt an NFC visit. Publish the result
        // as soon as the reader reports an insertion or a failure.
        if (!backgroundPoll) {
            publish(UsbReaderSnapshot(status = ReaderConnectionStatus.CHECKING))
        }
        ioExecutor.execute {
            closeActiveSession()
            val result = ccidSessionOpener.open(device)
            val session =
                when (result) {
                    is CcidSessionOpenResult.Ready -> result.session
                    is CcidSessionOpenResult.ActivationRequired -> result.session
                    is CcidSessionOpenResult.AccessNumberRequired -> result.session.also { bindPad(it, generation) }
                    else -> null
                }
            activeSession = session
            if (session != null) setupRemovalListener(session, device, generation)
            val (holder, cardDetails) =
                if (session != null && result !is CcidSessionOpenResult.AccessNumberRequired) {
                    session.holderDetails()
                } else {
                    null to null
                }
            mainHandler.post {
                if (
                    isStarted &&
                    generation == probeGeneration &&
                    selectedDevice?.deviceId == device.deviceId
                ) {
                    AppTrace.usbSessionOpenCompleted(result)
                    if (generation == replacementProbe) {
                        mainHandler.postDelayed({
                            if (generation == replacementProbe) replacementProbe = null
                        }, CARD_POLL_INTERVAL_MILLISECONDS)
                    }
                    publish(result.initialSnapshot(holder, cardDetails))
                    if (!travelReserved && !remoteTravelReserved &&
                        result is CcidSessionOpenResult.AccessNumberRequired
                    ) {
                        // Contactless sessions on dual/contactless pads require
                        // the card access number (PACE) before card applications
                        // can be read. If CAN is already cached for this reader,
                        // unlock immediately without re-prompting.
                        val storedCan = CanSessionStore.copySubmission()
                        if (storedCan != null) {
                            connect(storedCan)
                        }
                    }
                } else {
                    AppTrace.usbSessionOpenResultDiscarded()
                }
            }
        }
    }

    private fun checkCardPresence(
        device: UsbDevice,
        generation: Int,
    ) {
        fun current() = isStarted && generation == probeGeneration && selectedDevice?.deviceId == device.deviceId
        ioExecutor.execute {
            if (!current()) return@execute
            if (activeSession?.isCardPresent() != true) {
                closeActiveSession()
                mainHandler.post { if (current()) publishRemoval() }
            } else if (!monitorsRemoval) {
                mainHandler.post {
                    if (current() && latestSnapshot.cardPresence == CardPresence.PRESENT) {
                        mainHandler.removeCallbacks(cardPresencePollRunnable)
                        mainHandler.postDelayed(cardPresencePollRunnable, CARD_POLL_INTERVAL_MILLISECONDS)
                    }
                }
            }
        }
    }

    private fun setupRemovalListener(
        session: CcidUsbSession,
        device: UsbDevice,
        generation: Int,
    ) {
        val slot =
            UsbCardSlot(session.hasInterruptEndpoint, { if (generation == probeGeneration) invalidatePin() }) {
                isStarted && generation == probeGeneration && session.availableForProgress
            }
        cardSlot = slot
        if (!session.hasInterruptEndpoint) return
        session.observeRemoval(
            onMonitoringLost = {
                slot.monitoringLost()
                mainHandler.post { if (cardSlot === slot) publish(latestSnapshot) }
            },
            onSlotChanged = {
                slot.retire()
                mainHandler.post {
                    if (isStarted && generation == probeGeneration && cardSlot === slot) {
                        recheckReplacement(device, generation)
                    }
                }
            },
        ) {
            slot.retire()
            mainHandler.post {
                if (
                    !isStarted ||
                    generation != probeGeneration ||
                    selectedDevice?.deviceId != device.deviceId
                ) {
                    return@post
                }
                AppTrace.usbCardRemoved()
                closeActiveSessionAsync()
                publishRemoval()
            }
        }
    }

    private fun recheckReplacement(
        device: UsbDevice,
        generation: Int,
    ) {
        advanceGeneration()
        if (generation == replacementProbe) {
            // Repeated change before a stable observation. Keep only the presence poll
            // until the card leaves, with no identity, credential or reusable checkout.
            cardSlot = null
            publish(UsbReaderSnapshot(status = ReaderConnectionStatus.CARD_ERROR, cardPresence = CardPresence.PRESENT))
            return
        }
        replacementProbe = probeGeneration
        beginSessionOpen(device, probeGeneration)
    }

    private fun advanceGeneration() {
        cardSlot?.retire()
        probeGeneration += 1
        pad.clear()
    }

    private fun publishRemoval() {
        // Expire queued work before a poll can reopen even the same card.
        advanceGeneration()
        publish(UsbReaderSnapshot(status = ReaderConnectionStatus.READY, cardPresence = CardPresence.NOT_PRESENT))
    }

    private fun closeActiveSessionAsync() {
        ioExecutor.execute(::closeActiveSession)
    }

    private fun closeActiveSession() {
        cardSlot?.retire()
        cardSlot = null
        padOperations = null
        pad.unbind()
        activeSession?.close()
        activeSession = null
    }

    private fun publish(snapshot: UsbReaderSnapshot) {
        val enrichedSnapshot =
            snapshot.copy(
                accessKnown = snapshot.cardPresence == CardPresence.PRESENT && hasTravelAccess,
                availableReaders =
                    snapshot.availableReaders.ifEmpty {
                        usbManager.buildCurrentReaderInfos(snapshot, selectedDevice)
                    },
            )
        latestSnapshot = enrichedSnapshot
        AppTrace.usbSnapshotPublished(
            status = enrichedSnapshot.status,
            cardPresence = enrichedSnapshot.cardPresence,
        )
        mainHandler.removeCallbacks(cardPresencePollRunnable)
        if (shouldPoll(enrichedSnapshot)) {
            mainHandler.postDelayed(cardPresencePollRunnable, CARD_POLL_INTERVAL_MILLISECONDS)
        }
        stateListeners.toList().forEach { listener -> listener(enrichedSnapshot) }
    }

    private fun shouldPoll(snapshot: UsbReaderSnapshot): Boolean {
        if (!isStarted || selectedDevice == null || !snapshot.status.isPollable()) return false
        return snapshot.cardPresence != CardPresence.PRESENT || !monitorsRemoval
    }

    private companion object {
        const val USB_PERMISSION_REQUEST_CODE = 0x5246
        const val CARD_POLL_INTERVAL_MILLISECONDS = 1000L
        const val DIAGNOSTIC_AUTHENTICATION_MESSAGE = "RefineID signing test"
    }
}

private fun checkMainThread() {
    check(Looper.myLooper() == Looper.getMainLooper()) {
        "USB reader listeners must be changed on the main thread"
    }
}

/** Statuses with a selected reader whose card presence can change underneath. */
private fun ReaderConnectionStatus.isPollable(): Boolean =
    when (this) {
        ReaderConnectionStatus.READY,
        ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED,
        ReaderConnectionStatus.WRONG_ACCESS_NUMBER,
        ReaderConnectionStatus.ACTIVATION_REQUIRED,
        ReaderConnectionStatus.CARD_ERROR,
        ReaderConnectionStatus.TRANSPORT_ERROR,
        -> true

        else -> false
    }

private fun UsbDevice.toDescriptor(): UsbDeviceDescriptor =
    UsbDeviceDescriptor(
        deviceId = deviceId,
        interfaces =
            List(interfaceCount) { index ->
                UsbInterfaceDescriptor(
                    interfaceClass = getInterface(index).interfaceClass,
                )
            },
    )

internal fun <T> CompletableFuture<T>.awaitPreservingInterrupt(): T {
    var wasInterrupted = false
    while (true) {
        try {
            return get()
        } catch (_: InterruptedException) {
            wasInterrupted = true
        } finally {
            if (isDone && wasInterrupted) {
                Thread.currentThread().interrupt()
            }
        }
    }
}

private fun AuthenticationSignResult.toAuthenticationStatus(): AuthenticationStatus =
    when (this) {
        is AuthenticationSignResult.Success -> {
            AuthenticationStatus.SUCCEEDED
        }

        is AuthenticationSignResult.Failure -> {
            when (kind) {
                AuthenticationSignFailure.WRONG_PIN -> AuthenticationStatus.WRONG_PIN

                AuthenticationSignFailure.PIN_LOCKED -> AuthenticationStatus.PIN_LOCKED

                AuthenticationSignFailure.SAFETY_REFUSED -> AuthenticationStatus.REFUSED

                AuthenticationSignFailure.CARD_UNAVAILABLE,
                AuthenticationSignFailure.TRANSPORT_ERROR,
                AuthenticationSignFailure.INVALID_PIN,
                AuthenticationSignFailure.VERIFICATION_REJECTED,
                AuthenticationSignFailure.SIGNING_REJECTED,
                AuthenticationSignFailure.KEY_PROFILE_MISMATCH,
                AuthenticationSignFailure.LOCAL_VERIFICATION_FAILED,
                AuthenticationSignFailure.BRIDGE_ERROR,
                -> AuthenticationStatus.ERROR
            }
        }
    }

private fun UsbManager.buildCurrentReaderInfos(
    snapshot: UsbReaderSnapshot,
    selectedDevice: UsbDevice?,
): List<UsbReaderInfo> {
    val devices = deviceList.values.toList()
    val descriptors = devices.map { it.toDescriptor() }
    val allMatches = CcidReaderClassifier.classifyAll(descriptors)
    val ccidDevices = devices.filter { dev -> allMatches.any { it.deviceId == dev.deviceId } }
    return ccidDevices.map { dev ->
        val isSelected = dev.deviceId == selectedDevice?.deviceId
        val name =
            dev.productName?.ifBlank { null }
                ?: dev.manufacturerName?.let { "$it Smart Card Reader" }
                ?: ("Smart Card Reader (" + dev.deviceId + ")")
        UsbReaderInfo(
            deviceId = dev.deviceId,
            name = name,
            isSelected = isSelected,
            hasPermission = hasPermission(dev),
            cardPresence = if (isSelected) snapshot.cardPresence else null,
            holderName = if (isSelected) snapshot.holderName else null,
            isActivationRequired =
                if (isSelected) {
                    snapshot.status == ReaderConnectionStatus.ACTIVATION_REQUIRED
                } else {
                    false
                },
        )
    }
}

private fun CcidUsbSession.holderDetails(): Pair<String?, PersonCardDetails?> =
    try {
        copyAuthenticationCertificate().use { cert ->
            val details = PersonCardDetails.fromDer(cert.copyDer())
            (details?.holderName ?: CertificateHolderName.lineFromCertificate(cert)) to details
        }
    } catch (_: Exception) {
        null to null
    }

private fun UsbContactlessProgress.open(
    session: CcidUsbSession?,
    canBytes: ByteArray,
    read: ForegroundDocumentRead?,
    previousHolderName: String?,
    previousCardDetails: PersonCardDetails?,
): Pair<NativeContactlessOpenResult, UsbReaderSnapshot?> =
    observe(
        work = NfcOperationProgress.Work.OPEN,
        live = { read?.observer?.isLive() != false },
        succeeded = { it.first is NativeContactlessOpenResult.Success },
    ) {
        val opened =
            session?.openContactless(canBytes, read?.observer) ?: run {
                canBytes.fill(0)
                NativeContactlessOpenResult.Failure(NativeCertificateReadFailure.CARD_UNAVAILABLE)
            }
        // A passport has its own byte meter. Include any identity health read in this opening.
        val identity =
            if (opened is NativeContactlessOpenResult.Passport) {
                null
            } else {
                contactlessSnapshot(opened, session, previousHolderName, previousCardDetails)
            }
        opened to identity
    }

private fun NativeContactlessOpenResult.Passport.deliver(
    read: ForegroundDocumentRead?,
    access: UsbTravelAccess.Read?,
    candidate: ByteArray,
) {
    try {
        val valid =
            document.binding() != null && !document.displayName.isNullOrBlank() &&
                document.portrait == null && document.signature == null
        if (read != null && read.observer.isLive() && valid && access?.accept(candidate, document) == true) {
            read.finish(document)
        } else {
            document.close()
            read?.finish(null)
        }
    } finally {
        candidate.fill(0)
    }
}

private fun CcidSessionOpenResult.initialSnapshot(
    holder: String?,
    cardDetails: PersonCardDetails?,
): UsbReaderSnapshot =
    when (this) {
        is CcidSessionOpenResult.Ready -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.READY,
                cardPresence = CardPresence.PRESENT,
                holderName = holder,
                referenceScheme = referenceScheme,
                cardDetails = cardDetails,
                pin2RequiresChangeBeforeSigning = pin2RequiresChangeBeforeSigning,
            )
        }

        is CcidSessionOpenResult.AccessNumberRequired -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED,
                cardPresence = CardPresence.PRESENT,
            )
        }

        is CcidSessionOpenResult.ActivationRequired -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.ACTIVATION_REQUIRED,
                cardPresence = CardPresence.PRESENT,
                referenceScheme = referenceScheme,
                holderName = holder,
                cardDetails = cardDetails,
            )
        }

        CcidSessionOpenResult.NoCard -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.READY,
                cardPresence = CardPresence.NOT_PRESENT,
            )
        }

        CcidSessionOpenResult.CardError -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.CARD_ERROR,
            )
        }

        CcidSessionOpenResult.TransportError -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.TRANSPORT_ERROR,
            )
        }
    }

/** Coarse holder-facing status for one contactless connect attempt. */
private fun NativeCertificateReadFailure.toContactlessConnectStatus(): ReaderConnectionStatus =
    when (this) {
        NativeCertificateReadFailure.PACE_REJECTED -> {
            ReaderConnectionStatus.WRONG_ACCESS_NUMBER
        }

        NativeCertificateReadFailure.CARD_UNAVAILABLE,
        NativeCertificateReadFailure.REJECTED,
        NativeCertificateReadFailure.INVALID_CERTIFICATE,
        -> {
            ReaderConnectionStatus.CARD_ERROR
        }

        NativeCertificateReadFailure.TRANSPORT_ERROR,
        NativeCertificateReadFailure.BRIDGE_ERROR,
        -> {
            ReaderConnectionStatus.TRANSPORT_ERROR
        }

        NativeCertificateReadFailure.ACTIVATION_REQUIRED -> {
            ReaderConnectionStatus.ACTIVATION_REQUIRED
        }

        // Named only over a USB contactless reader, which has no PIN path for this card.
        NativeCertificateReadFailure.ORGANIZATION_CARD -> {
            ReaderConnectionStatus.CARD_ERROR
        }
    }

private fun UsbReaderSnapshot.withoutAuthentication(status: ReaderConnectionStatus): UsbReaderSnapshot =
    copy(
        status = status,
        holderName = null,
        cardDetails = null,
        availableReaders = emptyList(),
        authenticationStatus = AuthenticationStatus.IDLE,
        pin2RequiresChangeBeforeSigning = false,
    )

private fun contactlessSnapshot(
    result: NativeContactlessOpenResult,
    session: CcidUsbSession?,
    previousHolderName: String?,
    previousCardDetails: PersonCardDetails?,
): UsbReaderSnapshot =
    when (result) {
        is NativeContactlessOpenResult.Success -> {
            connectedIdentity(result, session, previousHolderName)
        }

        is NativeContactlessOpenResult.Passport -> {
            error("Passport handled separately")
        }

        is NativeContactlessOpenResult.ActivationRequired -> {
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.ACTIVATION_REQUIRED,
                cardPresence = CardPresence.PRESENT,
                awaitingActivationWithCan = true,
                holderName = null,
                cardDetails = null,
            )
        }

        is NativeContactlessOpenResult.Failure -> {
            val status = result.kind.toContactlessConnectStatus()
            UsbReaderSnapshot(
                status = status,
                cardPresence = CardPresence.PRESENT,
                holderName = previousHolderName,
                cardDetails = previousCardDetails,
            )
        }
    }

private fun connectedIdentity(
    result: NativeContactlessOpenResult.Success,
    session: CcidUsbSession?,
    previousHolderName: String?,
): UsbReaderSnapshot {
    val certificate = result.certificate
    val holderNameFromCert = CertificateHolderName.lineFromCertificate(certificate)
    val cardDetails =
        try {
            PersonCardDetails.fromDer(certificate.copyDer())
        } catch (_: Exception) {
            null
        }
    val effectiveHolder = cardDetails?.holderName ?: holderNameFromCert ?: previousHolderName
    val pin2ChangeRequired =
        if (result.preflight.referenceScheme == NativePinReferenceScheme.ESTONIAN) {
            val health = session?.probeCredentialHealth(readPinLengths = false)
            (health as? CardManagementResult.Success)
                ?.value
                ?.pin2RequiresChangeBeforeSigning == true
        } else {
            false
        }
    return UsbReaderSnapshot(
        status = ReaderConnectionStatus.READY,
        cardPresence = CardPresence.PRESENT,
        holderName = effectiveHolder,
        referenceScheme = result.preflight.referenceScheme,
        cardDetails = cardDetails,
        pin2RequiresChangeBeforeSigning = pin2ChangeRequired,
    )
}

private fun rememberIdentityAccess(
    result: NativeContactlessOpenResult,
    candidate: ByteArray,
    access: UsbTravelAccess.Read?,
) {
    if (result is NativeContactlessOpenResult.Success ||
        result is NativeContactlessOpenResult.ActivationRequired
    ) {
        if (access?.rememberIdentity(candidate) == true) CanSessionStore.remember(candidate)
    } else if (result is NativeContactlessOpenResult.Failure) {
        access?.reject()
        if (result.kind.toContactlessConnectStatus() == ReaderConnectionStatus.WRONG_ACCESS_NUMBER) {
            CanSessionStore.dropRejected(candidate)
        }
    }
}
