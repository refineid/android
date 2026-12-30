// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.CanSessionStore
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementService
import fi.refineid.android.core.CertificateHolderName
import fi.refineid.android.core.ForegroundDocumentRead
import fi.refineid.android.core.NativeCardAccessResult
import fi.refineid.android.core.NativeCardSessionMaterial
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeContactlessCore
import fi.refineid.android.core.NativeContactlessOpenResult
import fi.refineid.android.core.NativeContactlessSession
import fi.refineid.android.core.NativeOrganizationCard
import fi.refineid.android.core.NativeOrganizationOpenResult
import fi.refineid.android.core.NativePin1PreflightResult
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.NfcProfile
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin1Verification
import fi.refineid.android.core.Pin1VerificationResult
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.QualifiedCardService
import fi.refineid.android.core.QueuedCardManagementService
import fi.refineid.android.core.QueuedQualifiedCardService
import fi.refineid.android.core.attemptsLeft
import fi.refineid.android.core.organizationPin1Refused
import fi.refineid.android.core.primedAuthenticationCertificate
import fi.refineid.android.core.primedQualifiedCertificate
import fi.refineid.android.core.readOnOwnerThread
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.prime.PrimedCanStore
import fi.refineid.android.prime.needsRegistration
import fi.refineid.android.rapp.RappCardRoute
import fi.refineid.android.rapp.RappSigningEvidence
import fi.refineid.android.rapp.RappSigningRead
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.refineid_rapp.RappSigningAvailability
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume

/**
 * Contactless discovery and card sessions bound to one foreground
 * activity. Reader mode delivers each discovered tag once; recognition
 * runs a credential-free EF.CardAccess probe that names the card's kind. A
 * holder-entered CAN opens a citizen card's session, and PIN 1 an organization
 * card's; every operation re-runs PACE inside one bounded ISO-DEP connection on
 * a dedicated worker thread.
 */
@Suppress("TooManyFunctions", "LargeClass")
internal class NfcReaderController(
    context: Context,
    private val primedCanStore: PrimedCanStore,
    private val pinCache: AuthenticationPinCache,
) {
    private val applicationContext = context.applicationContext
    private val adapter: NfcAdapter? = NfcAdapter.getDefaultAdapter(applicationContext)
    internal val hasNfc: Boolean get() = adapter != null
    internal val scannerEnabled: Boolean get() = adapter?.isEnabled == true
    private val mainHandler = Handler(Looper.getMainLooper())
    private val probeExecutor = Executors.newSingleThreadScheduledExecutor()
    internal val pinPresence =
        NfcPinPresence<IsoDep>(
            connected = { it.isConnected },
            schedule = { action ->
                probeExecutor.schedule(action, PRESENCE_CHECK_DELAY_MILLISECONDS.toLong(), TimeUnit.MILLISECONDS)
            },
            invalidate = pinCache::clear,
        )
    private val stateListeners = linkedSetOf<(NfcReaderSnapshot) -> Unit>()

    @Volatile
    private var primedCardStored = primedCanStore.isPrimed()

    @Volatile
    private var rememberedDetails: PersonCardDetails? =
        if (primedCardStored) {
            primedCanStore.readAuthCertificateDer()?.let(PersonCardDetails::fromDer)
                ?: primedCanStore.readHolderName()?.let(PersonCardDetails::fromHolderName)
        } else {
            null
        }

    @Volatile
    private var rememberedHolderName: String? = rememberedDetails?.holderName

    @Volatile
    private var latestSnapshot =
        NfcReaderSnapshot(
            isPrimed = primedCardStored,
            holderName = rememberedHolderName,
            cardDetails = rememberedDetails,
            registrationGeneration = primedCanStore.registrationGeneration,
            travelRevision = primedCanStore.travelRevision,
            travelIdentity = primedCanStore.travelIdentity,
        )

    @Volatile
    private var attachedActivity: Activity? = null

    val identityProgress = NfcIdentityProgress()
    private val tapPrompts = NfcTapPrompts(identityProgress)
    val operationProgress = NfcOperationProgress { attachedActivity != null && tapPrompts.progressAllowed }

    @Volatile
    private var probeGeneration = 0
        set(value) {
            synchronized(NativeContactlessSession.issuerPublication) { field = value }
            publishedTag = null
            identityProgress.clear()
            operationProgress.clear()
        }

    @Volatile
    private var isForgetting = false

    // Serialize only the handoff between a reader callback and a foreground read.
    private val discovery = Any()

    /** Last ISO-DEP tag left resting in the field; worker-thread I/O only. */
    @Volatile
    private var latestIsoDep: IsoDep? = null

    /** Main thread. Only this handle may consume the prompt for the published observation. */
    private var publishedTag: IsoDep? = null

    /** Suppresses redundant recognition re-probes of a resting card. */
    private val reprobeThrottle = NfcReprobeThrottle()

    // Worker-thread confined. Main-thread state never owns a session.
    private var activeSession: ContactlessCardSession? = null

    /** What opens the card last read in the field; null before one has answered. */
    @Volatile
    private var recognizedKind: NfcCardKind? = null

    /** An organization card's PIN 1 tries, read before any entry. */
    @Volatile
    private var organizationPin1Attempts: PinRetries? = null

    /** The organization card's answer to the PIN 1 last offered to open it. */
    @Volatile
    private var organizationPin1Answer: Pin1Verification? = null

    /** Why the card last read in the field cannot be used. */
    @Volatile
    private var cardProblem: NfcCardProblem? = null

    /** Whether the current EstEID 2025 card's initial PIN 2 must be changed before signing. */
    @Volatile
    private var pin2RequiresChangeBeforeSigning = false

    private val isOpeningSession = AtomicBoolean(false)

    /** PIN 1 typed for an organization card not in the field; it opens the card at the next tap. */
    private val typedOrganizationPin1 = TypedOrganizationPin1(SystemClock::elapsedRealtime)

    /** Remote or local operations currently waiting on the card. */
    private val activeWaits = AtomicInteger(0)
    private var remoteTapEnteredPin = false

    @Volatile
    private var currentAuthCertDer: ByteArray? = null

    val currentAuthenticationCertificateDer: ByteArray?
        get() = currentAuthCertDer?.copyOf()

    private val feedback = NfcFeedback(applicationContext)

    // Tap-to-sign: a qualified signature waits for the holder to present
    // the card. A session this controller holds serves it and stays this
    // controller's; one the tap opens is the tap's to close. Session mutation
    // runs on the shared worker thread, so the qualified card service serves
    // whichever session is open.
    internal val tapToSign =
        NfcTapToSign(
            worker = probeExecutor,
            mainThread = HandlerSignTapMainThread(mainHandler),
            latestTag = { latestIsoDep },
            card =
                IsoDepSignTapCard(
                    activeSession = { activeSession },
                    adoptSession = { session -> activeSession = session },
                    organizationSession = ::organizationSessionFromStore,
                ),
            accessNumber = { CanSessionStore.canBytes() ?: primedCanStore.read() },
            closeSession = { closeActiveSession() },
            progress = operationProgress,
        )

    private fun sessionOps() = activeSession?.let { MeteredSessionOps(it, operationProgress) }

    internal val authenticationCardService =
        NfcAuthenticationCardService(
            presence = pinPresence,
            probeExecutor = probeExecutor,
            mainHandler = mainHandler,
            isReady = { latestSnapshot.status == NfcReaderStatus.CARD_READY },
            currentGeneration = { probeGeneration },
            activeSession = { activeSession?.let { MeteredCardSession(it, operationProgress) } },
            cachedCertificate = {
                val der = currentAuthenticationCertificateDer ?: primedCanStore.readAuthCertificateDer()
                der?.let {
                    fi.refineid.android.core
                        .primedAuthenticationCertificate(it)
                }
            },
            awaitReady = {
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                    if (!isCardReady) connect(null, null)
                    awaitCardReady()
                }
            },
            onCardLost = { generation -> cardLeftField(generation, promptLocally = true) },
        )

    internal val qualifiedCardService: QualifiedCardService =
        QueuedQualifiedCardService(
            worker = probeExecutor,
            postResult = { mainHandler.post(it) },
            isReady = {
                latestSnapshot.status == NfcReaderStatus.CARD_READY || tapToSign.inProgress
            },
            currentGeneration = { probeGeneration },
            activeSession = ::sessionOps,
            onCertificatePaceRejected = CanSessionStore::drop,
            // The signing request owns its tap prompt.
            onCertificateCardLost = { generation -> cardLeftField(generation, promptLocally = false) },
        )

    internal val cardManagementService: CardManagementService =
        QueuedCardManagementService(
            worker = probeExecutor,
            postResult = { mainHandler.post(it) },
            isReady = {
                latestSnapshot.status == NfcReaderStatus.CARD_READY ||
                    latestSnapshot.status == NfcReaderStatus.ACTIVATION_REQUIRED
            },
            currentGeneration = { probeGeneration },
            onPin2Updated = ::refreshSigningAfterPin2Update,
            activeSession = ::sessionOps,
        )

    private val adapterStateReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                if (intent?.action == NfcAdapter.ACTION_ADAPTER_STATE_CHANGED) {
                    AppTrace.nfcAdapterStateChanged()
                    if (!scannerEnabled) pinPresence.discovered(null)
                    if (attachedActivity != null) {
                        refreshReaderMode()
                    } else {
                        // Paired scanners advertise even without an activity.
                        stateListeners.toList().forEach { it(latestSnapshot) }
                    }
                }
            }
        }

    init {
        if (hasNfc) {
            applicationContext.registerReceiver(
                adapterStateReceiver,
                IntentFilter(NfcAdapter.ACTION_ADAPTER_STATE_CHANGED),
                Context.RECEIVER_EXPORTED,
            )
        }
    }

    private val readerCallback =
        NfcAdapter.ReaderCallback { tag -> onTagDiscovered(tag) }

    fun attach(activity: Activity) {
        checkMainThread()
        attachedActivity = activity
        if (adapter == null) {
            AppTrace.nfcAdapterMissing()
            publish(NfcReaderSnapshot(status = NfcReaderStatus.NOT_AVAILABLE))
            return
        }
        refreshReaderMode()
    }

    // The session outlives the activity: the privileged provider serves
    // a foreground browser while this app is stopped, so only adapter
    // loss, card loss, replacement, or process stop closes it.
    fun detach(activity: Activity) {
        checkMainThread()
        if (attachedActivity !== activity) {
            return
        }
        cancelDocument()
        identityProgress.clear()
        operationProgress.clear()
        travel(null)
        attachedActivity = null
        if (adapter != null) {
            adapter.disableReaderMode(activity)
            AppTrace.nfcReaderModeChanged(isEnabled = false)
        }
    }

    fun stop() {
        pinPresence.discovered(null)
        if (hasNfc) applicationContext.unregisterReceiver(adapterStateReceiver)
        probeGeneration += 1
        typedOrganizationPin1.drop()
        latestIsoDep = null
        tapToSign.cancel()
        probeExecutor.execute(::closeActiveSession)
        probeExecutor.shutdown()
    }

    fun addStateListener(listener: (NfcReaderSnapshot) -> Unit) {
        checkMainThread()
        stateListeners += listener
        listener(latestSnapshot)
    }

    fun removeStateListener(listener: (NfcReaderSnapshot) -> Unit) {
        checkMainThread()
        stateListeners -= listener
    }

    internal val authenticationSessionGeneration: Int get() = probeGeneration

    val snapshot: NfcReaderSnapshot
        get() = latestSnapshot

    val isCardReady: Boolean
        get() = latestSnapshot.status == NfcReaderStatus.CARD_READY

    /**
     * Waits for an open session, opening one on any recognized card whose
     * access number is known, for as long as [NfcCardWait] allows.
     */
    suspend fun awaitCardReady(): Boolean {
        if (travelReserved) return false
        suppressAutomaticLogin = false
        if (isCardReady) {
            return true
        }
        AppTrace.nfcAwaitCardReady(
            isCardReady = false,
            status = latestSnapshot.status.name,
            hasResting = latestIsoDep != null,
        )
        val snapshots = Channel<NfcReaderSnapshot>(Channel.CONFLATED)
        val listener: (NfcReaderSnapshot) -> Unit = { snapshots.trySend(it) }
        activeWaits.incrementAndGet()
        identityProgress.cancelPassive()
        try {
            var current =
                suspendCancellableCoroutine { continuation ->
                    mainHandler.post {
                        addStateListener(listener)
                        continuation.resume(latestSnapshot)
                    }
                }
            val startedAt = SystemClock.elapsedRealtime()
            var lastChangeAt = startedAt
            var wasWaitingOnHolder = false
            while (true) {
                if (current.status == NfcReaderStatus.CARD_READY) {
                    return true
                }
                openRestingCard(current.status)
                val waitingOnHolder =
                    NfcCardWait.waitsOnHolder(
                        status = current.status,
                        accessNumberKnown = accessNumberKnown(),
                        readerInFront = attachedActivity != null,
                    )
                if (wasWaitingOnHolder && !waitingOnHolder) {
                    lastChangeAt = SystemClock.elapsedRealtime()
                }
                wasWaitingOnHolder = waitingOnHolder
                val deadline =
                    NfcCardWait.deadline(
                        startedAt = startedAt,
                        lastChangeAt = lastChangeAt,
                        waitingOnHolder = waitingOnHolder,
                    )
                val remaining = deadline - SystemClock.elapsedRealtime()
                if (remaining <= 0) {
                    return false
                }
                val next = withTimeoutOrNull(remaining) { snapshots.receive() } ?: return false
                if (next.status != current.status) {
                    lastChangeAt = SystemClock.elapsedRealtime()
                }
                current = next
            }
        } finally {
            activeWaits.decrementAndGet()
            mainHandler.post { removeStateListener(listener) }
            snapshots.close()
        }
    }

    private fun accessNumberKnown(): Boolean = CanSessionStore.hasCan || primedCanStore.hasAccessNumber()

    /** An entry offered on recognition must never wait for a different card. */
    fun openObservedOrganization(
        observation: NfcObservation,
        pin1: Pin1Submission,
    ) {
        checkMainThread()
        val tag = currentTag(observation, NfcCardKind.ORGANIZATION)
        if (tag == null || observation.profile != NfcProfile.ORGANIZATION_PIN1) {
            pin1.close()
            return
        }
        suppressAutomaticLogin = false
        connectOrganization(pin1, tag, observation)
    }

    private fun currentTag(
        observation: NfcObservation,
        kind: NfcCardKind,
    ): IsoDep? =
        publishedTag?.takeIf {
            it === latestIsoDep && observation === latestSnapshot.observation &&
                latestSnapshot.status == NfcReaderStatus.CARD_RECOGNIZED &&
                recognizedKind == kind && !travelReserved && !hasTapPrompt()
        }

    /** The holder's PIN 1 for an organization card the phone has not read yet. */
    private fun connectOrganization(
        pin1: Pin1Submission,
        presented: IsoDep? = null,
        observation: NfcObservation? = null,
    ) {
        val resting = presented ?: latestIsoDep
        if (pinCache.isRejected(pin1)) {
            pin1.close()
            if (resting != null) {
                organizationPin1Answer = Pin1Verification(Pin1VerificationResult.WRONG_PIN)
                publish(latestSnapshot)
            } else {
                awaitTap()
            }
            return
        }
        if (resting == null) {
            // The card left the field: the PIN waits for its next tap.
            typedOrganizationPin1.hold(pin1)
            awaitTap()
            return
        }
        if (!isOpeningSession.compareAndSet(false, true)) {
            pin1.close()
            return
        }
        val generation = probeGeneration
        publish(NfcReaderSnapshot(status = NfcReaderStatus.CONNECTING, observation = observation))
        try {
            probeExecutor.execute { openOrganization(pin1, generation, resting, observation) }
        } catch (_: RejectedExecutionException) {
            isOpeningSession.set(false)
            pin1.close()
        }
    }

    /** Asks for the card to be tapped again. */
    private fun awaitTap() {
        refreshReaderMode(forceCycle = true, publishWaiting = false)
        publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true))
    }

    /** Worker-thread confined; PACE with PIN 1 and the reads through the channel. */
    private fun openOrganization(
        pin1: Pin1Submission,
        generation: Int,
        isoDep: IsoDep,
        observation: NfcObservation? = null,
    ) {
        val presentationBound = observation != null
        try {
            closeActiveSession()
            if (generation != probeGeneration) {
                pin1.close()
                AppTrace.nfcSessionOpenFailed()
                publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true)
                return
            }
            if (presentationBound && (latestIsoDep !== isoDep || !tagReachable { isoDep.isConnected })) {
                pin1.close()
                mainHandler.post { if (generation == probeGeneration) recognitionLost(isoDep) }
                return
            }
            if (!presentationBound && !ensureIsoDepConnected(isoDep)) {
                // The card left before the PIN reached it: the PIN waits for its next tap.
                typedOrganizationPin1.holdIfCurrent(pin1) { generation == probeGeneration }
                AppTrace.nfcSessionOpenFailed()
                publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true)
                return
            }
            val candidate = pin1.copyBytes()
            val transfer =
                operationProgress.start(NfcOperationProgress.Work.SESSION) { generation == probeGeneration }
            var succeeded = false
            try {
                val exchange = NfcNativeBlockExchange(IsoDepCardChannel(isoDep))
                // Connecting can outlive the wait. Do not start a PIN operation after cancellation.
                if (generation != probeGeneration || (presentationBound && latestIsoDep !== isoDep)) {
                    pin1.close()
                    return
                }
                when (val opened = NativeOrganizationCard.open(pin1, exchange)) {
                    is NativeOrganizationOpenResult.Opened -> {
                        handleOrganizationOpened(generation, opened, isoDep)
                        succeeded = true
                    }

                    is NativeOrganizationOpenResult.Refused -> {
                        handleOrganizationRefused(generation, opened.answer, candidate, isoDep, observation)
                    }

                    is NativeOrganizationOpenResult.Unreadable -> {
                        cardProblem = NfcCardProblem.READ_FAILED
                        closeResting(isoDep)
                        publishAsync(generation, opened.kind.toConnectStatus())
                    }
                }
            } finally {
                candidate.fill(0)
                transfer.finish(succeeded && generation == probeGeneration)
            }
        } finally {
            isOpeningSession.set(false)
        }
    }

    private fun handleOrganizationOpened(
        generation: Int,
        opened: NativeOrganizationOpenResult.Opened,
        isoDep: IsoDep,
    ) {
        val identity = opened.identity
        if (generation != probeGeneration) {
            identity.certificate.close()
            opened.qualifiedCertificate?.close()
            return
        }
        val (cardDetails, holderName) = extractCardDetails(identity)
        val certDer = identity.certificate.copyDer()
        val previous = currentAuthCertDer ?: primedCanStore.readAuthCertificateDer()
        if (previous != null && !previous.contentEquals(certDer)) {
            pinCache.clear()
            fi.refineid.android.browser.BrowserSessionStorage
                .clear()
        }
        // This setup drops the field before the next operation, so the opening PIN ends here.
        CanSessionStore.drop()
        primedCanStore.writeOrganization(certDer, opened.qualifiedCertificate?.copyDer(), holderName)
        primedCardStored = true
        rememberedHolderName = holderName
        rememberedDetails = cardDetails
        currentAuthCertDer = certDer
        recognizedKind = NfcCardKind.ORGANIZATION
        organizationPin1Attempts = identity.preflight.attemptsLeft()
        organizationPin1Answer = null
        // The open leaves the card inside PIN 1's secure-messaging channel, where
        // it refuses the plain EF.CardAccess read every later operation starts
        // with; dropping the connection resets the card's ISO-DEP session.
        dropConnection(isoDep)
        activeSession =
            OrganizationContactlessSession(
                isoDep = isoDep,
                authenticationCertificate = identity.certificate,
                qualifiedCertificate = opened.qualifiedCertificate,
            )
        activeSession?.let { card ->
            val health = card.probeCredentialHealth(readPinLengths = false)
            primedCanStore.writeAuthCertificateDer(
                certDer,
                RappSigningEvidence.read(health, card::readQualifiedCertificate),
            )
        }
        feedback.onCardSuccess()
        publishAsync(
            generation,
            NfcReaderStatus.CARD_READY,
            holderName = holderName,
            cardDetails = cardDetails,
            pin2ChangeRequired = false,
        )
    }

    /**
     * The card's answer reaches the holder with its count. Digits it refused
     * are remembered and never sent again; a card that is not an organization
     * card is read anew and named no PIN.
     */
    private fun handleOrganizationRefused(
        generation: Int,
        answer: Pin1Verification,
        candidate: ByteArray,
        isoDep: IsoDep,
        observation: NfcObservation?,
    ) {
        when (answer.result) {
            Pin1VerificationResult.CARD_UNAVAILABLE -> {
                closeResting(isoDep)
                signalLostCard()
                publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true)
            }

            Pin1VerificationResult.PACE_REJECTED -> {
                probe(isoDep, generation)
            }

            Pin1VerificationResult.TRANSPORT_ERROR, Pin1VerificationResult.BRIDGE_ERROR -> {
                cardProblem = NfcCardProblem.READ_FAILED
                closeResting(isoDep)
                publishAsync(generation, NfcReaderStatus.TRANSPORT_ERROR)
            }

            else -> {
                if (answer.result == Pin1VerificationResult.WRONG_PIN) {
                    pinCache.recordRejected(candidate.copyOf())
                    organizationPin1Attempts = answer.remainingRetries
                }
                organizationPin1Answer = answer
                feedback.onCardError()
                val pukNext =
                    answer.result == Pin1VerificationResult.PIN_LOCKED ||
                        answer.result == Pin1VerificationResult.SAFETY_REFUSED ||
                        organizationPin1Refused(organizationPin1Attempts)
                if (pukNext) {
                    organizationRecognized(isoDep, generation)
                } else {
                    val retry =
                        observation?.takeIf {
                            val current =
                                observe(
                                    isoDep,
                                    NfcCardKind.ORGANIZATION,
                                    it.paceEntries,
                                    answer.remainingRetries,
                                )
                            current.profile == it.profile
                        }
                    publishAsync(generation, NfcReaderStatus.CARD_RECOGNIZED, observation = retry, observedTag = isoDep)
                }
            }
        }
    }

    /**
     * Worker-thread confined; an organization card answered in the field. A
     * kept card's session comes from its stored certificates, and each
     * operation opens its own channel. An unknown card's PIN 1 counter is read
     * with no secret: a PIN the floor would refuse goes to the PUK's form,
     * otherwise the holder is asked for PIN 1.
     */
    private fun organizationRecognized(
        isoDep: IsoDep,
        generation: Int,
        paceEntries: Int? = null,
    ) {
        if (generation != probeGeneration) return
        recognizedKind = NfcCardKind.ORGANIZATION
        val stored = if (suppressAutomaticLogin) null else organizationSessionFromStore(isoDep)
        if (stored != null) {
            typedOrganizationPin1.drop()
            activeSession?.close()
            activeSession = stored
            currentAuthCertDer = primedCanStore.readAuthCertificateDer()
            organizationPin1Answer = null
            publishAsync(generation, NfcReaderStatus.CARD_READY)
            return
        }
        val counter =
            operationProgress.observeWhile(
                NfcOperationProgress.Work.PROBE,
                current = { generation == probeGeneration },
                succeeded = { it is NativePin1PreflightResult.Success },
            ) {
                NativeOrganizationCard.probePin1(NfcNativeBlockExchange(IsoDepCardChannel(isoDep)))
            }
        val state = (counter as? NativePin1PreflightResult.Success)?.preflight?.state
        organizationPin1Attempts = state?.attemptsLeft(NativePinReferenceScheme.ORGANIZATIONAL)
        if (organizationPin1Refused(organizationPin1Attempts)) {
            typedOrganizationPin1.drop()
            activeSession?.close()
            activeSession =
                OrganizationContactlessSession(
                    isoDep = isoDep,
                    authenticationCertificate = null,
                    qualifiedCertificate = null,
                    onUnlocked = { reprobeOrganization(isoDep, generation) },
                )
            publishAsync(generation, NfcReaderStatus.ACTIVATION_REQUIRED)
            return
        }
        val observation =
            paceEntries?.let {
                observe(isoDep, NfcCardKind.ORGANIZATION, it, (state as? NativePin1State.Remaining)?.attempts)
            }
        if (observation != null && observation.profile != NfcProfile.ORGANIZATION_PIN1) {
            typedOrganizationPin1.drop()
            recognizedKind = null
            cardProblem = NfcCardProblem.READ_FAILED
            publishAsync(generation, NfcReaderStatus.CARD_NOT_SUPPORTED, observedTag = isoDep)
            return
        }
        if (suppressAutomaticLogin) typedOrganizationPin1.drop()
        val typed = typedOrganizationPin1.take()
        if (typed == null || pinCache.isRejected(typed)) {
            typed?.close()
            publishAsync(generation, NfcReaderStatus.CARD_RECOGNIZED, observation = observation, observedTag = isoDep)
            return
        }
        // The holder typed PIN 1 before this tap; it opens the card now.
        isOpeningSession.set(true)
        publishAsync(generation, NfcReaderStatus.CONNECTING)
        openOrganization(typed, generation, isoDep)
    }

    /** Worker-thread confined; the session for the organization card this phone keeps, or null. */
    private fun organizationSessionFromStore(isoDep: IsoDep): ContactlessCardSession? {
        if (!primedCanStore.isOrganizationPrimed()) return null
        val certificate =
            primedCanStore.readAuthCertificateDer()?.let(::primedAuthenticationCertificate) ?: return null
        val qualified: NativeQualifiedCertificate? =
            primedCanStore.readQualifiedCertificateDer()?.let(::primedQualifiedCertificate)
        return OrganizationContactlessSession(
            isoDep = isoDep,
            authenticationCertificate = certificate,
            qualifiedCertificate = qualified,
        )
    }

    /** A card with no PIN blocked any more opens with PIN 1; it is read anew. */
    private fun reprobeOrganization(
        isoDep: IsoDep,
        generation: Int,
    ) {
        if (generation != probeGeneration) return
        try {
            probeExecutor.execute { probe(isoDep, generation) }
        } catch (_: RejectedExecutionException) {
            AppTrace.nfcProbeResultDiscarded()
        }
    }

    private fun closeResting(isoDep: IsoDep) {
        dropConnection(isoDep)
        if (latestIsoDep == isoDep) latestIsoDep = null
        AppTrace.nfcSessionClosed()
    }

    /** Close the tag's connection; the card stays in the field for the next operation. */
    private fun dropConnection(isoDep: IsoDep) {
        try {
            isoDep.close()
        } catch (_: IOException) {
            // The tag may already be gone; the result stands.
        } catch (_: SecurityException) {
            // The tag handle is out of date.
        } catch (_: IllegalStateException) {
            // Tag service unavailable.
        }
    }

    /** Opens a session on the recognized card resting in the field, when it can. */
    private fun openRestingCard(status: NfcReaderStatus) {
        val resting = latestIsoDep
        val canOpen =
            NfcCardWait.shouldOpenSession(
                status = status,
                cardInField = resting != null,
                accessNumberKnown = accessNumberKnown(),
                opening = isOpeningSession.get(),
            )
        if (resting == null || !canOpen || !isOpeningSession.compareAndSet(false, true)) {
            return
        }
        val inMemoryCan = CanSessionStore.canBytes()
        val generation = probeGeneration
        try {
            probeExecutor.execute {
                val storedCan = inMemoryCan ?: primedCanStore.read()
                if (storedCan == null) {
                    isOpeningSession.set(false)
                    AppTrace.nfcAccessNumberMissing()
                    return@execute
                }
                openSessionBytes(
                    canBytes = storedCan,
                    generation = generation,
                    mintOnSuccess = false,
                    pin1 = null,
                    isoDepTarget = resting,
                )
            }
        } catch (_: RejectedExecutionException) {
            inMemoryCan?.fill(0)
            isOpeningSession.set(false)
        }
    }

    /**
     * Open a contactless session and hold PIN1 for the session. A
     * supplied access number is minted for tap-to-open; a null one
     * reuses the minted access number for a PIN-only unlock.
     */
    fun connect(
        can: CanSubmission?,
        pin1: Pin1Submission? = null,
    ) {
        checkMainThread()
        if (travelReserved) {
            can?.close()
            pin1?.close()
            return
        }
        suppressAutomaticLogin = false
        if (pin1 != null) remoteTapEnteredPin = true
        if (can == null && pin1 != null && recognizedKind == NfcCardKind.ORGANIZATION && !isCardReady) {
            connectOrganization(pin1)
            return
        }
        val sameAsRemembered = can == null || CanSessionStore.matchesCurrent(can)
        can?.let { CanSessionStore.remember(it) }
        val generation = probeGeneration
        val inMemoryCanBytes = can?.transfer() ?: CanSessionStore.canBytes()
        if (isCardReady && activeSession != null) {
            if (sameAsRemembered) {
                pin1?.close()
                can?.close()
                inMemoryCanBytes?.fill(0)
                return
            }
        }
        val resting = latestIsoDep
        if (resting == null || !tagReachable { resting.isConnected }) {
            pinPresence.release()
            latestIsoDep = null
            inMemoryCanBytes?.fill(0)
            // Only hold a typed PIN 1 for an organization card when the holder
            // did not enter a personal-card CAN (security-review#84 A20): a
            // citizen PIN typed with a CAN must never be sent to an
            // organization card tapped next.
            if (can == null && recognizedKind != NfcCardKind.PERSONAL) {
                pin1?.let(typedOrganizationPin1::hold)
            } else {
                pin1?.close()
                typedOrganizationPin1.drop()
            }
            probeGeneration += 1
            refreshReaderMode(forceCycle = true, publishWaiting = false)
            // The holder asked to connect with no tag in the field:
            // prompt for the card instead of waiting silently.
            publish(
                NfcReaderSnapshot(
                    status = NfcReaderStatus.WAITING_FOR_CARD,
                    awaitingCard = true,
                ),
            )
            return
        }
        if (!isOpeningSession.compareAndSet(false, true)) {
            inMemoryCanBytes?.fill(0)
            pin1?.close()
            return
        }
        publish(NfcReaderSnapshot(status = NfcReaderStatus.CONNECTING))
        AppTrace.nfcConnectStarted()
        try {
            probeExecutor.execute {
                // primedCanStore.read() decrypts Android Keystore ciphertext;
                // it must run off the main thread — resolved here on the executor.
                val canBytes = inMemoryCanBytes ?: CanSessionStore.canBytes() ?: primedCanStore.read()
                if (canBytes == null) {
                    isOpeningSession.set(false)
                    pin1?.let { typedOrganizationPin1.holdIfCurrent(it) { generation == probeGeneration } }
                    // A card with no access number, or one not read yet, says
                    // what it needs when it answers; a PIN 1 typed for it
                    // opens an organization card.
                    if (ensureIsoDepConnected(resting)) {
                        probe(resting, generation)
                    } else {
                        publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true)
                    }
                    return@execute
                }
                val mint = can != null || CanSessionStore.hasCan
                openSessionBytes(
                    canBytes = canBytes,
                    generation = generation,
                    mintOnSuccess = mint,
                    pin1 = pin1,
                    isoDepTarget = resting,
                )
            }
        } catch (_: RejectedExecutionException) {
            isOpeningSession.set(false)
            inMemoryCanBytes?.fill(0)
            pin1?.close()
        }
    }

    @Volatile
    private var documentRead: ForegroundDocumentRead? = null

    /** A deliberate read may discover a passport. Passive taps never opt in. */
    fun readDocument(
        read: ForegroundDocumentRead,
        observation: NfcObservation? = null,
    ) {
        checkMainThread()
        if (travelReserved || attachedActivity == null || adapter?.isEnabled != true || tapToSign.inProgress) {
            read.finish(null)
            return
        }
        val tag = observation?.let { currentTag(it, NfcCardKind.PERSONAL) }
        if (observation != null && tag == null) {
            read.finish(null)
            return
        }
        documentRead?.close()
        typedOrganizationPin1.drop()
        // Claim the entry before publishing the read to the NFC callback.
        val claimed = tag?.let { read.take() }
        synchronized(discovery) {
            if (tag != null && latestIsoDep !== tag) {
                claimed?.close()
                read.finish(null)
                return
            }
            suppressAutomaticLogin = true
            probeGeneration += 1
            latestIsoDep = tag
            documentRead = read
        }
        if (tag != null) {
            publish(NfcReaderSnapshot(status = NfcReaderStatus.CONNECTING))
            readDocumentTag(read, tag, probeGeneration, claimed)
        } else {
            publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true))
            refreshReaderMode(forceCycle = true, publishWaiting = false)
        }
    }

    private fun readDocumentTag(
        read: ForegroundDocumentRead,
        target: IsoDep,
        generation: Int,
        claimed: CanSubmission? = null,
    ) {
        if (generation != probeGeneration || read !== documentRead || !read.observer.isLive()) {
            claimed?.close()
            return
        }
        val entry = claimed ?: read.take() ?: return
        feedback.onCardDiscovered()
        try {
            probeExecutor.execute {
                if (generation != probeGeneration || !read.observer.isLive()) {
                    entry.close()
                    retireRead(read)
                    return@execute
                }
                if (claimed != null && (latestIsoDep !== target || !tagReachable { target.isConnected })) {
                    entry.close()
                    mainHandler.post { if (generation == probeGeneration) recognitionLost(target) }
                    retireRead(read)
                    return@execute
                }
                isOpeningSession.set(true)
                latestIsoDep = target
                val meter = identityProgress.begin { generation == probeGeneration && read.observer.isLive() }
                openSessionBytes(entry.transfer(), generation, true, null, target, read, meter)
            }
        } catch (_: RejectedExecutionException) {
            entry.close()
            retireRead(read)
        }
    }

    private fun retireRead(
        read: ForegroundDocumentRead,
        completed: NfcIdentityProgress.Read? = null,
    ) {
        mainHandler.post {
            if (documentRead === read) {
                documentRead = null
                completed?.finish(true)
                if (completed == null && latestSnapshot.awaitingCard) publish(latestSnapshot.copy(awaitingCard = false))
                read.finish(null)
            }
        }
    }

    private fun refreshReaderMode(
        forceCycle: Boolean = false,
        publishWaiting: Boolean = true,
    ) {
        checkMainThread()
        val activity = attachedActivity ?: return
        val nfcAdapter = adapter ?: return
        if (nfcAdapter.isEnabled) {
            if (forceCycle) {
                pinPresence.discovered(null)
                try {
                    nfcAdapter.disableReaderMode(activity)
                } catch (_: IllegalStateException) {
                } catch (_: SecurityException) {
                }
            }
            val extras =
                Bundle().apply {
                    putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, PRESENCE_CHECK_DELAY_MILLISECONDS)
                }
            nfcAdapter.enableReaderMode(
                activity,
                readerCallback,
                READER_MODE_FLAGS,
                extras,
            )
            AppTrace.nfcReaderModeChanged(isEnabled = true)
            if (publishWaiting &&
                latestSnapshot.status != NfcReaderStatus.CARD_READY &&
                latestSnapshot.status != NfcReaderStatus.ACTIVATION_REQUIRED
            ) {
                probeGeneration += 1
                publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD))
            }
        } else {
            nfcAdapter.disableReaderMode(activity)
            AppTrace.nfcReaderModeChanged(isEnabled = false)
            probeGeneration += 1
            try {
                probeExecutor.execute(::closeActiveSession)
            } catch (_: RejectedExecutionException) {
                // The executor only stops when the process is terminating.
            }
            publish(NfcReaderSnapshot(status = NfcReaderStatus.TURNED_OFF))
            travelScan?.finish(null)
        }
    }

    @Volatile
    private var travelScan: fi.refineid.android.core.TravelScan? = null

    @Volatile
    private var localTravelReserved = false

    @Volatile
    private var remoteTravelReserved = false

    private val travelReserved get() = localTravelReserved || remoteTravelReserved

    /** Reserve before the UI attaches, including a request opened through a notification. */
    fun reserveForRemoteTravel(reserved: Boolean) {
        checkMainThread()
        remoteTravelReserved = reserved
        if (reserved) suppressLogin()
    }

    @Volatile
    private var suppressAutomaticLogin = false

    /** Do not let a document presented during consent or entry mint a login registration. */
    fun reserveTravel() {
        checkMainThread()
        localTravelReserved = true
        suppressLogin()
    }

    private fun suppressLogin() {
        if (latestIsoDep != null || isOpeningSession.get()) suppressAutomaticLogin = true
        probeGeneration += 1
    }

    fun travel(scan: fi.refineid.android.core.TravelScan?) {
        checkMainThread()
        travelScan?.close()
        travelScan = scan
        if (scan == null) {
            localTravelReserved = false
            return
        }
        if (attachedActivity == null || adapter?.isEnabled != true || tapToSign.inProgress || isOpeningSession.get()) {
            scan.finish(null)
            return
        }
        probeGeneration += 1
        latestIsoDep = null
        probeExecutor.execute(::closeActiveSession)
        publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD))
        refreshReaderMode(forceCycle = true, publishWaiting = false)
    }

    private fun readTravel(
        scan: fi.refineid.android.core.TravelScan,
        isoDep: IsoDep,
    ) {
        probeExecutor.execute {
            if (travelScan !== scan || attachedActivity == null || scan.consumed) return@execute
            val tap = latestSnapshot
            scan.onDetected()
            feedback.onCardDiscovered()
            if (!ensureIsoDepConnected(isoDep)) {
                scan.finish(null)
                return@execute
            }
            try {
                val channel = IsoDepCardChannel(isoDep)
                scan.run(
                    NfcNativeBlockExchange(channel),
                    {
                        synchronized(primedCanStore) {
                            if (
                                scan.identity == null || scan.identity != primedCanStore.travelIdentity ||
                                tap.registrationGeneration != primedCanStore.registrationGeneration ||
                                tap.travelRevision != primedCanStore.travelRevision
                            ) {
                                null
                            } else {
                                primedCanStore.read()
                            }
                        }
                    },
                    extendedNfc = scan.localCardDetails && channel.supportsExtendedReads(),
                ) { travelScan === scan && attachedActivity != null && scannerEnabled }
            } finally {
                dropConnection(isoDep)
            }
        }
    }

    /** Reader-mode callback; arrives on an NFC system thread. */
    private fun onTagDiscovered(tag: Tag) {
        val generation = probeGeneration
        if (isForgetting) return
        val isoDep = IsoDep.get(tag)
        pinPresence.discovered(isoDep)
        AppTrace.nfcTagDiscovered(isIsoDep = isoDep != null)
        // The stack re-polls a resting card after each closed connection;
        // an open session survives that by adopting the fresh handle.
        // Card substitution is safe here: every operation starts with
        // PACE against the session CAN, so a different card fails the
        // handshake before any credential could reach it.
        val isSessionActive =
            latestSnapshot.status == NfcReaderStatus.CARD_READY ||
                latestSnapshot.status == NfcReaderStatus.ACTIVATION_REQUIRED
        if (isoDep == null) {
            if (!isSessionActive) {
                publishAsync(generation, NfcReaderStatus.CARD_NOT_SUPPORTED)
            }
            return
        }
        if (travelReserved) suppressAutomaticLogin = true
        travelScan?.let { scan ->
            readTravel(scan, isoDep)
            return
        }
        documentRead?.takeIf { it.observer.isLive() && !travelReserved && !tapToSign.inProgress }?.let {
            readDocumentTag(it, isoDep, generation)
            return
        }
        // A travel read owns its presentation. Once released, later taps may
        // read public metadata, but cannot reuse a stored login or a pending PIN.
        val sameHandle =
            synchronized(discovery) {
                if (generation != probeGeneration || travelReserved || documentRead != null) return
                if (isSessionActive && suppressAutomaticLogin && !tapToSign.inProgress) return
                val same = latestIsoDep === isoDep
                latestIsoDep = isoDep
                same
            }
        // A tap-to-sign in progress claims the tag before recognition, so
        // signing never depends on a card already resting in the field.
        if (tapToSign.inProgress) {
            feedback.onCardDiscovered()
            try {
                probeExecutor.execute {
                    tapToSign.onTag(isoDep)
                }
            } catch (_: RejectedExecutionException) {
                AppTrace.nfcProbeResultDiscarded()
            }
            return
        }
        if (isSessionActive) {
            // The field cycled, so the card left and is back in place.
            feedback.onCardDiscovered()
            try {
                probeExecutor.execute {
                    adoptRestingTag(isoDep, generation)
                }
            } catch (_: RejectedExecutionException) {
                AppTrace.nfcProbeResultDiscarded()
            }
            return
        }
        recognizeOrOpen(isoDep, generation, sameHandle)
    }

    private fun recognizeOrOpen(
        isoDep: IsoDep,
        generation: Int,
        sameHandle: Boolean,
    ) {
        val passiveTap = passiveReadProgress(generation)
        val prompted = hasTapPrompt()
        val storedCan = if (suppressAutomaticLogin) null else CanSessionStore.canBytes() ?: primedCanStore.read()
        if (storedCan != null) {
            feedback.onCardDiscovered()
            if (!isOpeningSession.compareAndSet(false, true)) {
                storedCan.fill(0)
                return
            }
            try {
                probeExecutor.execute {
                    openSessionBytes(
                        canBytes = storedCan,
                        generation = generation,
                        mintOnSuccess = true,
                        pin1 = null,
                        isoDepTarget = isoDep,
                        meter = passiveTap?.invoke(),
                        showOperation = prompted && hasTapPrompt(),
                    )
                }
            } catch (_: RejectedExecutionException) {
                isOpeningSession.set(false)
                AppTrace.nfcProbeResultDiscarded()
            }
            return
        }
        if (reprobeThrottle.shouldSkip(latestSnapshot.status, sameHandle)) return
        feedback.onCardDiscovered()
        publishAsync(generation, NfcReaderStatus.CHECKING)
        try {
            probeExecutor.execute {
                probe(isoDep, generation)
            }
        } catch (_: RejectedExecutionException) {
            AppTrace.nfcProbeResultDiscarded()
        }
    }

    private fun hasTapPrompt(): Boolean = tapPrompts.remoteActive || activeWaits.get() > 0

    /** A passive tap with a saved CAN can open the identity row without a local read prompt. */
    private fun passiveReadProgress(generation: Int): (() -> NfcIdentityProgress.Read?)? =
        identityProgress.passiveTap {
            generation == probeGeneration && attachedActivity != null && !travelReserved && activeWaits.get() == 0
        }

    /** Worker-thread confined; the resting card was re-polled by the stack. */
    private fun adoptRestingTag(
        isoDep: IsoDep,
        generation: Int,
    ) {
        if (generation != probeGeneration) {
            AppTrace.nfcProbeResultDiscarded()
            return
        }
        val session = activeSession
        if (session == null) {
            // The snapshot outlived its session; the card is read anew.
            probe(isoDep, generation)
            return
        }
        AppTrace.nfcTagAdopted()
        session.adopt(isoDep)
        mainHandler.post {
            if (generation == probeGeneration) {
                publish(latestSnapshot.copy(tagGeneration = latestSnapshot.tagGeneration + 1))
            }
        }
    }

    /**
     * Whether any holder intent is waiting on the card: a remembered
     * access number or a primed card means presenting the tag advances
     * a real operation, so losing it deserves a prompt. Pure idle
     * listening has neither and stays silent.
     */
    private fun wantsCard(): Boolean = CanSessionStore.hasCan || primedCardStored

    /** Worker-thread confined; owns the ISO-DEP connection. */
    private fun probe(
        isoDep: IsoDep,
        generation: Int,
    ) {
        reprobeThrottle.onProbe()
        closeActiveSession()
        if (generation != probeGeneration) {
            AppTrace.nfcProbeResultDiscarded()
            return
        }
        try {
            isoDep.connect()
            isoDep.timeout = TRANSCEIVE_TIMEOUT_MILLISECONDS
        } catch (_: IOException) {
            if (latestIsoDep == isoDep) {
                latestIsoDep = null
            }
            AppTrace.nfcSessionOpenFailed()
            publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = wantsCard())
            return
        } catch (_: SecurityException) {
            if (latestIsoDep == isoDep) {
                latestIsoDep = null
            }
            AppTrace.nfcSessionOpenFailed()
            publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = wantsCard())
            return
        } catch (_: IllegalStateException) {
            if (latestIsoDep == isoDep) {
                latestIsoDep = null
            }
            AppTrace.nfcSessionOpenFailed()
            publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = wantsCard())
            return
        }
        if (generation != probeGeneration) {
            dropConnection(isoDep)
            return
        }
        val result =
            operationProgress.observeWhile(
                NfcOperationProgress.Work.PROBE,
                current = { generation == probeGeneration },
                succeeded = { it is NativeCardAccessResult.Success && it.summary.cardKind != null },
            ) {
                NativeContactlessCore.probeCardAccess(
                    exchange = NfcNativeBlockExchange(IsoDepCardChannel(isoDep)),
                )
            }
        if (generation != probeGeneration || latestIsoDep !== isoDep) {
            dropConnection(isoDep)
            return
        }
        cardProblem = result.cardProblem()
        if (result is NativeCardAccessResult.Success) {
            val summary = result.summary
            recognizedKind = summary.cardKind
            if (summary.cardKind == NfcCardKind.ORGANIZATION) {
                organizationRecognized(isoDep, generation, summary.paceEntryCount)
                return
            }
            typedOrganizationPin1.drop()
            val observation = observe(isoDep, summary.cardKind, summary.paceEntryCount)
            publishAsync(generation, result.toReaderStatus(), observation = observation, observedTag = isoDep)
            return
        } else {
            try {
                isoDep.close()
            } catch (_: IOException) {
                // The tag may already be gone; the probe result stands.
            } catch (_: SecurityException) {
                // The tag handle is out of date.
            } catch (_: IllegalStateException) {
                // Tag service unavailable.
            }
            if (latestIsoDep == isoDep) {
                latestIsoDep = null
            }
            AppTrace.nfcSessionClosed()
            if (result.toReaderStatus() == NfcReaderStatus.WAITING_FOR_CARD) {
                signalLostCard()
            }
        }
        recognizedKind = null
        publishAsync(generation, result.toReaderStatus())
    }

    private fun observe(
        tag: IsoDep,
        kind: NfcCardKind?,
        entries: Int,
        remaining: PinRetries? = null,
    ): NfcObservation {
        val technologies = tag.tag.techList
        val technology =
            when {
                NfcA::class.java.name in technologies -> IsoDepTechnology.A
                NfcB::class.java.name in technologies -> IsoDepTechnology.B
                else -> IsoDepTechnology.UNKNOWN
            }
        val history = if (technology == IsoDepTechnology.A) tag.historicalBytes else null
        return NfcObservation(technology, NativeContactlessCore.entry(history, kind, remaining), entries)
    }

    private fun ensureIsoDepConnected(isoDep: IsoDep): Boolean =
        try {
            if (!isoDep.isConnected) {
                isoDep.connect()
            }
            isoDep.timeout = TRANSCEIVE_TIMEOUT_MILLISECONDS
            true
        } catch (_: IOException) {
            false
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }

    private fun handleOpenSuccess(
        generation: Int,
        opened: NativeContactlessOpenResult.Success,
        canBytes: ByteArray,
        pin1: Pin1Submission?,
        mintOnSuccess: Boolean,
        isoDep: IsoDep,
        material: NativeCardSessionMaterial,
        beforePublication: () -> Unit,
    ) {
        CanSessionStore.remember(canBytes)
        recognizedKind = NfcCardKind.PERSONAL
        typedOrganizationPin1.drop()
        val (cardDetails, holderName) = extractCardDetails(opened)
        rememberedHolderName = holderName
        rememberedDetails = cardDetails
        val certDer = opened.certificate.copyDer()
        val previous = currentAuthCertDer ?: primedCanStore.readAuthCertificateDer()
        if (previous != null && !previous.contentEquals(certDer)) {
            // Another card replaced the one a held PIN 1 belongs to (RAPP
            // v26.11.2 section 11 item 2).
            pinCache.clear()
            fi.refineid.android.browser.BrowserSessionStorage
                .clear()
        }
        currentAuthCertDer = certDer.copyOf()
        val registering =
            mintOnSuccess &&
                opened.preflight.referenceScheme != NativePinReferenceScheme.ORGANIZATIONAL &&
                needsRegistration(primedCanStore.hasAccessNumber(), primedCanStore.readAuthCertificateDer(), certDer)
        if (registering) {
            primedCanStore.write(canBytes.copyOf())
            primedCanStore.writeHolderName(holderName)
            primedCardStored = true
            AppTrace.nfcPrimedMinted()
        } else if (primedCardStored) {
            primedCanStore.writeHolderName(holderName)
        }
        pin1?.close()
        val session =
            ContactlessSession(
                isoDep = isoDep,
                can = canBytes,
                material = material,
                heldSession = true,
            )
        activeSession = session
        val signing =
            RappSigningEvidence.forPriming(
                opened.preflight.referenceScheme,
                session.signingHealth(),
            )
        if (primedCardStored) {
            primedCanStore.writeAuthCertificateDer(certDer, signing, opened.preflight.referenceScheme)
        }
        val pin2ChangeRequired = signing.availability == RappSigningAvailability.PIN2_CHANGE_REQUIRED
        feedback.onCardSuccess()
        beforePublication()
        publishAsync(
            generation,
            NfcReaderStatus.CARD_READY,
            holderName = holderName,
            cardDetails = cardDetails,
            pin2ChangeRequired = pin2ChangeRequired,
        )
    }

    private fun handleOpenActivationRequired(
        generation: Int,
        canBytes: ByteArray,
        pin1: Pin1Submission?,
        isoDep: IsoDep,
        material: NativeCardSessionMaterial,
    ) {
        recognizedKind = NfcCardKind.PERSONAL
        CanSessionStore.remember(canBytes)
        pin1?.close()
        typedOrganizationPin1.drop()
        // PACE proved the access number against this card, so it is kept
        // from here on, activated or not: the holder is not asked for it
        // again at the activation tap, and a mismatch on a later tap
        // forgets it as for any card. A card awaiting activation has no
        // identity: nothing of it is kept, and whatever an earlier card
        // left in memory or in the store goes, so no name is shown and no
        // identity is offered to a paired computer until an activated open
        // reads the certificate.
        currentAuthCertDer = null
        rememberedHolderName = null
        rememberedDetails = null
        primedCanStore.write(canBytes.copyOf())
        primedCanStore.writeHolderName(null)
        primedCanStore.writeAuthCertificateDer(null)
        primedCardStored = true
        activeSession =
            ContactlessSession(
                isoDep = isoDep,
                can = canBytes,
                material = material,
                heldSession = true,
            )
        feedback.onCardSuccess()
        publishAsync(
            generation,
            NfcReaderStatus.ACTIVATION_REQUIRED,
            holderName = null,
            cardDetails = null,
            pin2ChangeRequired = false,
        )
    }

    private fun handleOpenFailure(
        generation: Int,
        status: NfcReaderStatus,
        canBytes: ByteArray,
        pin1: Pin1Submission?,
        material: NativeCardSessionMaterial,
        isoDep: IsoDep,
        organizationCard: Boolean,
        foregroundRead: Boolean,
    ) {
        currentAuthCertDer = null
        if (organizationCard) {
            // The card named itself an organization card: the PIN 1 typed
            // with the access number opens it.
            pin1?.let { typedOrganizationPin1.holdIfCurrent(it) { generation == probeGeneration } }
        } else {
            pin1?.close()
        }
        if (status == NfcReaderStatus.WRONG_CAN) {
            recognizedKind = NfcCardKind.PERSONAL
            CanSessionStore.dropRejected(canBytes)
            if (!foregroundRead) {
                primedCanStore.clear()
                primedCardStored = false
                rememberedHolderName = null
                rememberedDetails = null
            }
            feedback.onCardError()
        }
        canBytes.fill(0)
        material.close()
        NativeContactlessSession.close()
        // The card has no access number and the one offered was not named to
        // it; what the holder kept stays, and the card says what it needs.
        if (organizationCard) {
            organizationRecognized(isoDep, generation)
            return
        }
        val keepAlive = status == NfcReaderStatus.WRONG_CAN && tagReachable { isoDep.isConnected }
        if (!keepAlive) {
            try {
                isoDep.close()
            } catch (_: IOException) {
            } catch (_: SecurityException) {
            } catch (_: IllegalStateException) {
            }
            if (latestIsoDep == isoDep) {
                latestIsoDep = null
            }
            AppTrace.nfcSessionClosed()
        }
        if (status == NfcReaderStatus.WAITING_FOR_CARD) {
            signalLostCard()
        }
        publishAsync(
            generation,
            status,
            awaitingCard = status == NfcReaderStatus.WAITING_FOR_CARD,
            pin2ChangeRequired = if (status == NfcReaderStatus.WRONG_CAN) false else null,
        )
    }

    /** The error tone for a card that slipped away while something waited on it. */
    private fun signalLostCard() {
        if (activeWaits.get() > 0 || wantsCard()) {
            feedback.onCardError()
        }
    }

    /**
     * Worker-thread confined; runs PACE, certificate read, and
     * preflight, owning and zeroizing the transferred digits.
     */
    private fun openSessionBytes(
        canBytes: ByteArray,
        generation: Int,
        mintOnSuccess: Boolean,
        pin1: Pin1Submission?,
        isoDepTarget: IsoDep? = latestIsoDep,
        read: ForegroundDocumentRead? = null,
        meter: NfcIdentityProgress.Read? = null,
        showOperation: Boolean = read == null,
    ) {
        val transfer =
            if (showOperation && meter == null) {
                operationProgress.start(NfcOperationProgress.Work.OPEN) { generation == probeGeneration }
            } else {
                null
            }
        var succeeded = false
        try {
            AppTrace.nfcOpenSessionStarted(
                hasTarget = isoDepTarget != null,
                generation = generation,
                mintOnSuccess = mintOnSuccess,
            )
            closeActiveSession()
            val isoDep = isoDepTarget ?: latestIsoDep
            if (isoDep == null || generation != probeGeneration) {
                canBytes.fill(0)
                pin1?.close()
                publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = true)
                return
            }
            if (!ensureIsoDepConnected(isoDep)) {
                if (latestIsoDep == isoDep) {
                    latestIsoDep = null
                }
                canBytes.fill(0)
                pin1?.close()
                AppTrace.nfcSessionOpenFailed()
                signalLostCard()
                publishAsync(generation, NfcReaderStatus.WAITING_FOR_CARD, awaitingCard = wantsCard())
                return
            }
            val channel = IsoDepCardChannel(isoDep)
            val exchange = NfcNativeBlockExchange(channel, meter)
            val material = NativeCardSessionMaterial()
            val observer = read?.let { meter?.passportObserver() ?: it.observer }
            val opened =
                NativeContactlessSession.connect(
                    canBytes.copyOf(),
                    exchange,
                    passport = observer,
                    extendedPassport = observer != null && channel.supportsExtendedReads(),
                    currentProbe = { generation == probeGeneration },
                )
            if (read != null && (!read.observer.isLive() || generation != probeGeneration)) {
                (opened as? NativeContactlessOpenResult.Passport)?.document?.close()
                (opened as? NativeContactlessOpenResult.Success)?.certificate?.close()
                NativeContactlessSession.close()
                material.close()
                canBytes.fill(0)
                dropConnection(isoDep)
                return
            }
            if (read != null && opened !is NativeContactlessOpenResult.Passport) {
                suppressAutomaticLogin = false
            }
            when (opened) {
                is NativeContactlessOpenResult.Passport -> {
                    material.close()
                    pin1?.close()
                    canBytes.fill(0)
                    dropConnection(isoDep)
                    finishPassportRead(read, generation, opened, meter)
                }

                is NativeContactlessOpenResult.Success -> {
                    material.cacheAuthenticationCertificate(opened.certificate)
                    material.cachePin1Preflight(opened.preflight)
                    if (generation == probeGeneration) {
                        handleOpenSuccess(generation, opened, canBytes, pin1, mintOnSuccess, isoDep, material) {
                            // A new eID registration retires passport reads. Finish its own read first.
                            if (read != null) retireRead(read, meter)
                        }
                        succeeded = true
                    } else {
                        canBytes.fill(0)
                        pin1?.close()
                        material.close()
                    }
                }

                is NativeContactlessOpenResult.ActivationRequired -> {
                    if (generation == probeGeneration) {
                        handleOpenActivationRequired(generation, canBytes, pin1, isoDep, material)
                    } else {
                        canBytes.fill(0)
                        pin1?.close()
                        material.close()
                    }
                }

                is NativeContactlessOpenResult.Failure -> {
                    handleOpenFailure(
                        generation = generation,
                        status = opened.kind.toConnectStatus(),
                        canBytes = canBytes,
                        pin1 = pin1,
                        material = material,
                        isoDep = isoDep,
                        organizationCard = opened.kind == NativeCertificateReadFailure.ORGANIZATION_CARD,
                        foregroundRead = read != null,
                    )
                }
            }
        } finally {
            isOpeningSession.set(false)
            transfer?.finish(succeeded && generation == probeGeneration)
            finishRead(read, meter, succeeded)
        }
    }

    private fun finishRead(
        read: ForegroundDocumentRead?,
        meter: NfcIdentityProgress.Read?,
        succeeded: Boolean,
    ) {
        // The successful foreground eID read already queued its completion before registration.
        if (read != null && succeeded) return
        if (meter != null) mainHandler.post { meter.finish(succeeded) }
        if (read != null) retireRead(read)
    }

    private fun finishPassportRead(
        read: ForegroundDocumentRead?,
        generation: Int,
        opened: NativeContactlessOpenResult.Passport,
        meter: NfcIdentityProgress.Read?,
    ) {
        if (read == null || generation != probeGeneration) {
            opened.document.close()
            return
        }
        read.preparePassport(opened.document)
        mainHandler.post {
            if (generation == probeGeneration && documentRead === read) {
                publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD))
                documentRead = null
                meter?.finish(!opened.document.displayName.isNullOrBlank())
                read.finish(opened.document)
            } else {
                opened.document.close()
            }
        }
    }

    private fun extractCardDetails(opened: NativeContactlessOpenResult): Pair<PersonCardDetails?, String?> {
        val certificate =
            when (opened) {
                is NativeContactlessOpenResult.Success -> opened.certificate
                is NativeContactlessOpenResult.Passport -> null
                is NativeContactlessOpenResult.ActivationRequired -> null
                is NativeContactlessOpenResult.Failure -> null
            }
        val holderNameFromCert = certificate?.let(CertificateHolderName::lineFromCertificate)
        val cardDetails: PersonCardDetails? =
            certificate?.let { cert ->
                try {
                    PersonCardDetails.fromDer(cert.copyDer())
                } catch (_: Exception) {
                    null
                }
            }
        val holderName = cardDetails?.holderName ?: holderNameFromCert
        return Pair(cardDetails, holderName)
    }

    /** On the NFC worker, retire the lost session before delivering the failed read.
     * The registered identity can still answer a later tap. */
    private fun cardLeftField(
        generation: Int,
        promptLocally: Boolean,
    ) {
        if (generation != probeGeneration) return
        val sessionWasActive = activeSession != null
        closeActiveSession()
        publishAsync(
            generation,
            NfcReaderStatus.WAITING_FOR_CARD,
            awaitingCard = promptLocally && sessionWasActive,
        )
    }

    private fun closeActiveSession() {
        pinPresence.release()
        currentAuthCertDer = null
        activeSession?.close()
        activeSession = null
    }

    /** Leave an NFC activation without forgetting an unrelated registered identity or a wired card. */
    fun dismissActivation(snapshot: NfcReaderSnapshot) {
        checkMainThread()
        if (latestSnapshot.status != NfcReaderStatus.ACTIVATION_REQUIRED ||
            snapshot.registrationGeneration != latestSnapshot.registrationGeneration ||
            snapshot.cardKind != latestSnapshot.cardKind
        ) {
            return
        }
        isForgetting = true
        probeGeneration += 1
        val generation = probeGeneration
        val resting = latestIsoDep
        latestIsoDep = null
        pinPresence.discovered(null)
        typedOrganizationPin1.drop()
        organizationPin1Attempts = null
        organizationPin1Answer = null
        recognizedKind = null
        if (snapshot.cardKind == NfcCardKind.PERSONAL) {
            CanSessionStore.drop()
            primedCardStored = false
        }
        // Avoid immediately selecting the dismissed card again while it is still resting on the phone.
        if (resting != null) {
            try {
                adapter?.ignore(resting.tag, PRESENCE_CHECK_DELAY_MILLISECONDS, null, mainHandler)
            } catch (_: SecurityException) {
                // A stale tag is already out of the field.
            } catch (_: IllegalStateException) {
                // The adapter stopped. The local session still needs closing.
            }
        }
        probeExecutor.execute {
            closeActiveSession()
            synchronized(primedCanStore) {
                if (snapshot.cardKind == NfcCardKind.PERSONAL &&
                    snapshot.registrationGeneration == primedCanStore.registrationGeneration &&
                    !primedCanStore.hasAuthCertificate()
                ) {
                    primedCanStore.clear()
                }
            }
            mainHandler.post {
                isForgetting = false
                if (probeGeneration == generation) {
                    publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD))
                }
            }
        }
    }

    /** Forget the primed card so the next tap requires the access number again. */
    fun forgetPrimedCard(onCleared: () -> Unit = {}) {
        checkMainThread()
        AppTrace.nfcPrimedForgotten()
        pinPresence.discovered(null)
        CanSessionStore.drop()
        rememberedHolderName = null
        rememberedDetails = null
        primedCardStored = false
        recognizedKind = null
        pin2RequiresChangeBeforeSigning = false
        organizationPin1Attempts = null
        organizationPin1Answer = null
        typedOrganizationPin1.drop()
        isForgetting = true
        probeGeneration += 1
        try {
            probeExecutor.execute {
                CanSessionStore.drop()
                primedCanStore.clear()
                pinCache.clear()
                fi.refineid.android.browser.BrowserSessionStorage
                    .clear()
                primedCardStored = false
                rememberedHolderName = null
                rememberedDetails = null
                closeActiveSession()
                mainHandler.post {
                    isForgetting = false
                    publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD))
                }
                onCleared()
            }
        } catch (_: RejectedExecutionException) {
            isForgetting = false
            onCleared()
        }
    }

    internal val sessionGeneration: Int
        get() = probeGeneration

    /** A public read for one selected registration. A late or cancelled answer cannot update the offer. */
    suspend fun readDeferredSigning(expected: RappSigningRead): RappSigningEvidence? {
        val route = expected.insertion.route as? RappCardRoute.Nfc ?: return null
        val generation = probeGeneration
        return suspendCancellableCoroutine { continuation ->
            fun current() =
                continuation.isActive && generation == probeGeneration &&
                    route.registration == primedCanStore.registrationGeneration

            readOnOwnerThread(
                probeExecutor,
                mainHandler,
                ::current,
                { activeSession as? ContactlessSession },
                {},
                { evidence: RappSigningEvidence? -> continuation.resume(evidence) },
            ) { card ->
                if (!expected.offer.certificate
                        .toWire()
                        .contentEquals(currentAuthCertDer)
                ) {
                    return@readOnOwnerThread null
                }
                operationProgress
                    .observeWhile(
                        NfcOperationProgress.Work.SESSION,
                        ::current,
                        { it?.qualified != null },
                    ) {
                        card?.discoverSigning(expected)
                    }?.also {
                        if (it.interrupted) cardLeftField(generation, promptLocally = false)
                    }
            }
        }
    }

    // A successful unblock may leave the first-use flag unchanged. Only a
    // fresh positive read can restore a withdrawn signing offer.
    private fun refreshSigningAfterPin2Update(generation: Int) {
        val auth = currentAuthenticationCertificateDer ?: return
        val registration = primedCanStore.registrationGeneration

        fun current() =
            generation == probeGeneration &&
                registration == primedCanStore.registrationGeneration &&
                auth.contentEquals(currentAuthCertDer)
        readOnOwnerThread(
            probeExecutor,
            mainHandler,
            ::current,
            ::sessionOps,
            {},
            { evidence: RappSigningEvidence? ->
                if (evidence != null && !evidence.interrupted) {
                    synchronized(primedCanStore) {
                        if (!current() || !auth.contentEquals(primedCanStore.readAuthCertificateDer())) {
                            return@readOnOwnerThread
                        }
                        primedCanStore.writeAuthCertificateDer(auth, evidence)
                    }
                    publish(latestSnapshot)
                }
            },
        ) { card ->
            card?.let {
                RappSigningEvidence.read(it.probeCredentialHealth(readPinLengths = false), it::readQualifiedCertificate)
            }
        }
    }

    /** Update whether the current EstEID 2025 NFC card still requires changing its initial PIN 2. */
    fun setPin2RequiresChangeBeforeSigning(
        required: Boolean,
        expectedGeneration: Int? = null,
    ) {
        checkMainThread()
        if (
            (expectedGeneration != null && expectedGeneration != probeGeneration) ||
            pin2RequiresChangeBeforeSigning == required
        ) {
            return
        }
        pin2RequiresChangeBeforeSigning = required
        publish(latestSnapshot)
    }

    /** Forget the held PIN 1 so subsequent operations require PIN entry again. */
    fun forgetPin1() {
        checkMainThread()
        pinCache.clear()
        typedOrganizationPin1.drop()
    }

    /**
     * Dismiss the present-card prompt without forgetting anything: the
     * reader keeps listening and the stored access number stays.
     */
    fun cancelAuthenticationPreparation(onCleared: () -> Unit = {}) {
        checkMainThread()
        probeGeneration += 1
        cancelAwaitingCard()
        try {
            probeExecutor.execute {
                closeActiveSession()
                mainHandler.post(onCleared)
            }
        } catch (_: RejectedExecutionException) {
            onCleared()
        }
        publish(
            NfcReaderSnapshot(
                status = NfcReaderStatus.WAITING_FOR_CARD,
                isPrimed = latestSnapshot.isPrimed,
                cardDetails = latestSnapshot.cardDetails,
            ),
        )
    }

    /** The phone request shows its own prompt until the wait ends. */
    fun beginRemoteTap(): (() -> Unit)? {
        checkMainThread()
        val release = tapPrompts.beginRemote(latestSnapshot.awaitingCard) ?: return null
        operationProgress.clear()
        remoteTapEnteredPin = false
        return {
            checkMainThread()
            if (!isCardReady) release.cancelProgress(operationProgress)
            // Invalidate queued organization-card work before disposing of a pending PIN.
            if (remoteTapEnteredPin && !isCardReady) cancelAuthenticationPreparation()
            // An NFC open may finish after cancellation. Drain its posted state first.
            try {
                probeExecutor.execute { mainHandler.post { release() } }
            } catch (_: RejectedExecutionException) {
                release()
            }
        }
    }

    /** USB can take over while the phone still shows a prompt for the earlier document. */
    fun cancelPendingDocument(read: ForegroundDocumentRead) {
        checkMainThread()
        if (documentRead === read && latestSnapshot.awaitingCard) cancelDocument()
    }

    private fun cancelDocument() {
        val old = documentRead ?: return
        documentRead = null
        probeGeneration += 1
        old.finish(null)
        if (latestSnapshot.awaitingCard) publish(latestSnapshot.copy(awaitingCard = false))
    }

    fun cancelAwaitingCard() {
        checkMainThread()
        identityProgress.clear()
        operationProgress.clear()
        cancelDocument()
        typedOrganizationPin1.drop()
        if (latestSnapshot.awaitingCard) {
            publish(latestSnapshot.copy(awaitingCard = false))
        }
    }

    private fun publishAsync(
        generation: Int,
        status: NfcReaderStatus,
        isPrimedOpening: Boolean = false,
        holderName: String? = null,
        cardDetails: PersonCardDetails? = null,
        awaitingCard: Boolean = false,
        pin2ChangeRequired: Boolean? = null,
        observation: NfcObservation? = null,
        observedTag: IsoDep? = null,
    ) {
        mainHandler.post {
            if (generation == probeGeneration && (observedTag == null || latestIsoDep === observedTag)) {
                publishedTag = observedTag
                if (pin2ChangeRequired != null) {
                    pin2RequiresChangeBeforeSigning = pin2ChangeRequired
                }
                publish(
                    NfcReaderSnapshot(
                        status = status,
                        observation = observation,
                        isPrimed = primedCardStored,
                        isPrimedOpening = isPrimedOpening,
                        holderName = holderName ?: rememberedHolderName,
                        cardDetails = cardDetails ?: rememberedDetails,
                        awaitingCard = awaitingCard,
                    ),
                )
            } else {
                AppTrace.nfcProbeResultDiscarded()
            }
        }
    }

    private fun publish(snapshot: NfcReaderSnapshot) {
        val holder =
            (if (primedCardStored) primedCanStore.readHolderName() else null)
                ?: snapshot.holderName
                ?: rememberedHolderName
        val details =
            snapshot.cardDetails
                ?: (if (holder != null && holder == rememberedHolderName) rememberedDetails else null)
                ?: holder?.let { PersonCardDetails.fromHolderName(it) }
        val kind = recognizedKind
        latestSnapshot =
            snapshot.copy(
                awaitingCard = tapPrompts.showLocal(snapshot.awaitingCard),
                // A kept organization card opens a citizen card with nothing.
                isPrimed = primedCardStored && (kind != NfcCardKind.PERSONAL || !primedOrganizationOnly()),
                holderName = holder,
                cardDetails = details,
                registrationGeneration = primedCanStore.registrationGeneration,
                travelRevision = primedCanStore.travelRevision,
                travelIdentity = primedCanStore.travelIdentity,
                cardKind = kind,
                pin1AttemptsLeft = organizationPin1Attempts,
                pin1Answer = organizationPin1Answer,
                cardProblem = if (snapshot.status in CARD_UNUSABLE) cardProblem ?: NfcCardProblem.READ_FAILED else null,
                pin2RequiresChangeBeforeSigning =
                    pin2RequiresChangeBeforeSigning && holder != null && kind != NfcCardKind.ORGANIZATION,
            )
        AppTrace.nfcSnapshotPublished(latestSnapshot.status)
        if (latestSnapshot.awaitingCard) {
            AppTrace.nfcAwaitingCard()
        }
        if (snapshot.status == NfcReaderStatus.CARD_RECOGNIZED) {
            latestIsoDep?.let { watchRecognition(it, latestSnapshot) }
        }
        stateListeners.toList().forEach { listener -> listener(latestSnapshot) }
    }

    /** Public card recognition lasts only for this resting tag. No card commands or PIN attempts. */
    private fun watchRecognition(
        tag: IsoDep,
        recognized: NfcReaderSnapshot,
    ) {
        probeExecutor.schedule({
            if (latestIsoDep !== tag || latestSnapshot !== recognized || isOpeningSession.get()) return@schedule
            val present = tagReachable { tag.isConnected }
            mainHandler.post {
                if (latestIsoDep !== tag || latestSnapshot !== recognized || isOpeningSession.get()) return@post
                if (present) {
                    watchRecognition(tag, recognized)
                } else {
                    recognitionLost(tag)
                }
            }
        }, PRESENCE_CHECK_DELAY_MILLISECONDS.toLong(), TimeUnit.MILLISECONDS)
    }

    private fun recognitionLost(tag: IsoDep) {
        if (latestIsoDep !== tag) return
        latestIsoDep = null
        publishedTag = null
        recognizedKind = null
        organizationPin1Attempts = null
        organizationPin1Answer = null
        publish(NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD))
    }

    private fun primedOrganizationOnly(): Boolean = !primedCanStore.hasAccessNumber() && !CanSessionStore.hasCan

    private fun checkMainThread() {
        check(Looper.myLooper() == Looper.getMainLooper()) {
            "NFC reader state must be changed on the main thread"
        }
    }

    private companion object {
        /** ISO-DEP over NFC-A or NFC-B; the card carries no NDEF. */
        const val READER_MODE_FLAGS =
            NfcAdapter.FLAG_READER_NFC_A or
                NfcAdapter.FLAG_READER_NFC_B or
                NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK

        /** Bound on one contactless exchange, PACE cryptography included. */
        const val TRANSCEIVE_TIMEOUT_MILLISECONDS = 15_000

        const val PRESENCE_CHECK_DELAY_MILLISECONDS = 250
    }
}
