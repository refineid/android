// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

@file:Suppress("TooGenericExceptionCaught", "TooManyFunctions", "LargeClass")

package fi.refineid.android.rapp

import android.content.Context
import fi.refineid.android.R
import fi.refineid.android.TravelAvailability
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationCardReads
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.CertificateIdentity
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.Pin1Lease
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin2Submission
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.QualifiedCardService
import fi.refineid.android.core.QualifiedSignFailure
import fi.refineid.android.core.QualifiedSignResult
import fi.refineid.android.core.QualifiedSigningAlgorithm
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import fi.refineid.android.core.authenticationFailure
import fi.refineid.android.core.primedQualifiedCertificate
import fi.refineid.android.diagnostics.AppTrace
import fi.refineid.android.prime.PrimedCanStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import uniffi.refineid_rapp.RappAnnouncementCandidate
import uniffi.refineid_rapp.RappBridgeAction
import uniffi.refineid_rapp.RappBridgeActionKind
import uniffi.refineid_rapp.RappCardKeyProfile
import uniffi.refineid_rapp.RappCardReader
import uniffi.refineid_rapp.RappCloseReason
import uniffi.refineid_rapp.RappEndpointRole
import uniffi.refineid_rapp.RappOperationBridge
import uniffi.refineid_rapp.RappPairRecord
import uniffi.refineid_rapp.RappPreAuthenticationLimiter
import uniffi.refineid_rapp.RappProgressEvent
import uniffi.refineid_rapp.RappSessionBridge
import uniffi.refineid_rapp.RappSignatureAlgorithm
import uniffi.refineid_rapp.RappSigningAvailability
import uniffi.refineid_rapp.RappTravelDocument
import uniffi.refineid_rapp.rappFreshInstanceName
import uniffi.refineid_rapp.rappQuitWithdrawalBoundMs
import uniffi.refineid_rapp.rappRandomByteCounts
import uniffi.refineid_rapp.rappSessionRecord
import uniffi.refineid_rapp.rappWithdrawnRecord
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.Executors

/**
 * The custodian side of RAPP v26.11.2: serves the paired computers' sessions
 * over the stream transport and over Bluetooth (`fi.refineid.rapp.ble`,
 * section 5), asks the holder for PINs on this phone, and runs the card
 * commands through the card services.
 *
 * The phone serves one session at a time whichever transport carries it
 * (STPA CC-67): a dial on either transport opens a session only as
 * [RappSessionAdmission] allows, and a busy session is never displaced.
 * Operations take the card one at a time, in the order they arrived, across
 * that session and any earlier one whose card command is still finishing
 * (section 8.2 item 2).
 *
 * Session state changes, and every frame is queued on its transport, under
 * one lock. Each transport writes its frames off the calling thread, in the
 * order they were queued, and closes a connection only after the frames
 * queued before; so frames leave in the order their bridge sealed them, a
 * frame of one session never goes out on another's transport, and every
 * public call returns without waiting on the network.
 */
internal class RappPhoneProxyDispatcher(
    private val context: Context,
    private val scope: CoroutineScope,
    private val inbox: RappAuthorizationInbox,
    private val keyguard: RappKeyguard,
    pinCache: AuthenticationPinCache? = null,
    private val primedCanStore: PrimedCanStore? = null,
    private val authCardService: () -> AuthenticationCardService?,
    private val qualifiedCardService: () -> QualifiedCardService?,
    private val readDeferredSigning: suspend (RappSigningRead) -> RappSigningEvidence?,
    private val isCardReady: () -> Boolean = { false },
    private val currentTravel: () -> TravelAvailability,
    private val captureTravel: (RappCardRoute) -> ((AuthenticationCardIdentity?) -> Boolean),
    private val awaitCardReady: suspend () -> Boolean = { false },
    private val beginRemoteTap: () -> (() -> Unit)?,
    private val offeredCard: suspend (Boolean) -> RappOfferedCard = { RappOfferedCard.Absent },
    private val cardRoute: () -> RappCardRoute = { RappCardRoute.Nfc(0L) },
    private val cardReader: () -> RappCardReader = { RappCardReader.ABSENT },
    private val onAuthenticationVerified: ((ByteArray, Pin1Retention, Long) -> Boolean)? = null,
    private val capturePin2ChangeRequired: ((QualifiedCardService) -> (() -> Unit))? = null,
) : AutoCloseable {
    private var activeListener: StreamRelayListener? = null
    private var bleServer: RappBleGattServer? = null
    private var sessionRouting: RappSessionRouting? = null
    private var withdrawalJob: Job? = null
    private var hintRefreshJob: Job? = null
    private var vault: AndroidRappVault? = null
    private val catalog = RappPairCatalog(context)
    private val dialGate = RappSessionDialGate(RappPreAuthenticationLimiter())
    private val pin1Custody = RappPin1Custody(pinCache, ::liveRequester)

    @Volatile
    private var isClosed = false

    /** Whether the holder switched Remote Access off and the withdrawal is under way (section 4.5). */
    private var withdrawing = false

    /** The connection that carries the session; null while none is routed. */
    @Volatile
    private var served: RappServedTransport? = null

    /** Ends a Bluetooth session whose handshake has not completed in time. */
    private var handshakeDeadlineJob: Job? = null

    /** Monotonic milliseconds when the session was established. */
    private var establishedAtMs = 0L

    /** Monotonic milliseconds when the session's last operation ended. */
    @Volatile
    private var lastOperationEndedMs = 0L

    /** The instance name the session record is published under, as the responder last confirmed it. */
    @Volatile
    private var announcedInstance: String? = null

    /** The routed pairing of the session being served. */
    @Volatile
    private var routed: RappStoredPair? = null

    @Volatile
    private var sessionBridge: RappSessionBridge? = null

    /** The established session; null while none is. */
    @Volatile
    private var operationBridge: RappOperationBridge? = null

    /**
     * Completes once the session whose own close waits for the requester's
     * echo has ended: the echo arrived, the wait passed, or the link went
     * (section 7.1 item 7); null while no close of this phone waits.
     */
    @Volatile
    private var closing: CompletableDeferred<Unit>? = null

    /** Ends the session that waits for its echo once the wait passes. */
    private var closeEchoDeadlineJob: Job? = null

    /** The reason of this phone's own close that waits for its echo; null while none waits. */
    private var ownCloseReason: RappCloseReason? = null

    /** Completes once the established session carried its first `card.status` (section 8.4 item 1). */
    @Volatile
    private var cardReported: CompletableDeferred<Unit>? = null

    private var livenessJob: Job? = null
    private var operationJob: Job? = null
    private var operationDeadline = 0UL
    private var travelConnection = TravelConnection()
    private var runningOperation: RappOperationId? = null

    /** Guards the session's state and its transport; frames are queued in the order their bridge sealed them. */
    private val sessionLock = Any()

    /** The card serves one operation at a time (section 8.2 item 2). */
    private val card = Mutex()

    /** The session whose operation holds [card]; null while the card is free. */
    @Volatile
    private var cardHolder: RappOperationBridge? = null

    /** One lane for card reports: the two readers' listeners call in on their own threads. */
    private val cardStatusLane = Executors.newSingleThreadExecutor().asCoroutineDispatcher()

    /** Cleared on every change of card or signing eligibility, including a return to the same card. */
    @Volatile
    private var selectedLeaf: RappSigningSelection? = null

    private val statusUpdates = Mutex()
    private val routes = RappCardLifetime()
    private var activeTravel: TravelApproval? = null
    private var restriction: RappSigningEvidence? = null

    @Volatile
    private var lastReadAuthCertDer: ByteArray? = null

    private val _connectedPeer = MutableStateFlow<PairedPeer?>(null)
    val connectedPeer: StateFlow<PairedPeer?> = _connectedPeer.asStateFlow()

    val isListening: Boolean
        get() = activeListener != null

    val listeningPort: Int?
        get() = activeListener?.port

    val cachedAuthCertDer: ByteArray?
        get() = lastReadAuthCertDer?.copyOf()

    /** A card command's result, or why the command never answered. */
    private sealed interface CardRun<out T> {
        class Answered<T>(
            val result: T,
        ) : CardRun<T>

        class Missing(
            val failure: RappCardFailure,
        ) : CardRun<Nothing>
    }

    /** The PIN the holder entered last for one operation; replaced, and the old one closed, after a wrong PIN. */
    private class HeldPin<P : AutoCloseable>(
        submission: P,
    ) : AutoCloseable {
        var submission: P = submission
            private set

        fun replace(next: P) {
            submission.close()
            submission = next
        }

        override fun close() = submission.close()
    }

    companion object {
        private const val NANOS_PER_MICROSECOND = 1_000L

        /** How often liveness and operation deadlines are checked (section 8.3). */
        private const val LIVENESS_POLL_INTERVAL_MS = 1_000L

        /** The longest deadline a requester may set, its default when it sets none (section 8.1 item 2). */
        private const val MAXIMUM_OPERATION_LIFETIME_MS = 300_000UL

        /** How long the withdrawn record stays advertised (RAPP section 4.5: 2 to 10 seconds). */
        private const val WITHDRAWN_ANNOUNCEMENT_MS = 3_000L

        /** How long this phone waits for the echo of its own close (section 7.1 item 7). */
        private val CLOSE_ECHO_WAIT_MS = rappQuitWithdrawalBoundMs().toLong()

        /** How long a routed Bluetooth link has to complete `Noise_KK`, the stream listener's bound. */
        private const val BLUETOOTH_HANDSHAKE_DEADLINE_MS = StreamRelayListener.DEFAULT_HANDSHAKE_TIMEOUT_MS

        private val RANDOM_BYTE_COUNTS = rappRandomByteCounts()

        /** The value random material is overwritten with once used. */
        private const val ERASED: Byte = 0

        private fun elapsedMicros(startedNs: Long): Long = (System.nanoTime() - startedNs) / NANOS_PER_MICROSECOND
    }

    private fun dismissInbox() {
        inbox.travelCan.clear()
        scope.launch(Dispatchers.Main) { inbox.dismissAll() }
    }

    /**
     * Starts the one session listener for every stored pairing (RAPP
     * discovery hierarchy section 4.2-4.3), and the Bluetooth server beside
     * it when the holder allows it.
     *
     * It is published under a fresh random instance name with the RAPP wire date,
     * `mode=session` and the rotating hints of the most recently used
     * pairings. Each connection names its pairing only through the routing
     * tag in its preamble.
     */
    fun startListening(vault: AndroidRappVault) {
        synchronized(sessionLock) {
            if (isClosed) return
            withdrawalJob?.cancel()
            withdrawalJob = null
            // A withdrawal stopped the advertisement for good; serving again starts a fresh server.
            if (withdrawing) stopBluetooth()
            withdrawing = false
            this.vault = vault
            // The new listener ends the stream's connection; a Bluetooth session keeps its link.
            if (served == RappServedTransport.Stream) dropConnection()
            activeListener?.close()
            sessionRouting?.close()
            sessionRouting = RappSessionRouting()
            listen(vault)
            serveBluetooth()
        }
    }

    private fun listen(vault: AndroidRappVault) {
        val listener =
            StreamRelayListener(
                context = context,
                scope = scope,
                bindAddress = StreamRelayListener.LAN_BIND_ADDRESS,
            ) { event ->
                handleRelayEvent(event)
            }
        activeListener = listener
        val instance = rappFreshInstanceName()
        announcedInstance = instance
        listener.onRegistered = { registered ->
            // Hints are bound to the instance name; a name the responder
            // changed to resolve a conflict gets its own record.
            if (activeListener === listener && registered != announcedInstance) {
                announcedInstance = registered
                listener.updateAttributes(sessionAttributes(vault))
            }
        }
        listener.start(instance, sessionAttributes(vault))
        RappCustodianService.ensureRunning(context)
        hintRefreshJob?.cancel()
        // Each hint window rebuilds the served set and rotates hints; the
        // listener stops once nothing is left to serve.
        hintRefreshJob =
            scope.launch {
                while (isActive && activeListener === listener) {
                    delay(StreamRendezvousName.millisUntilNextWindow(System.currentTimeMillis()))
                    if (activeListener === listener) {
                        pairingsChanged()
                    }
                }
            }
    }

    /** Republishes the session record after the set of served pairings changed. */
    fun refreshAnnouncement() {
        val listener = activeListener ?: return
        val vlt = vault ?: return
        listener.updateAttributes(sessionAttributes(vlt))
    }

    /**
     * The pairings changed: the session record is republished, or the
     * listener stops once no custodian pairing is left to serve.
     */
    fun pairingsChanged() {
        val vlt = vault ?: return
        val pairs = RappStoredPairs.served(catalog, vlt)
        val serves = pairs.any { it.pairing.role == RappEndpointRole.PROXY }
        pairs.forEach { it.record.close() }
        if (serves) refreshAnnouncement() else stopListening()
    }

    /**
     * Session-mode TXT attributes carrying the current rotating discovery
     * hints of the most recently used custodian pairings (discovery
     * hierarchy section 4.3).
     */
    private fun sessionAttributes(vault: AndroidRappVault): Map<String, String> {
        val now = StreamRendezvousName.nowUnixSeconds().toULong()
        return try {
            StreamRendezvousName.attributes(rappSessionRecord(announcementCandidates(vault) { it.discoveryHint(now) }))
        } catch (_: Exception) {
            StreamRendezvousName.attributes(StreamRendezvousName.MODE_SESSION)
        }
    }

    /** One announcement candidate per served custodian pairing, with its last use. */
    private fun announcementCandidates(
        vault: AndroidRappVault,
        hint: (RappPairRecord) -> ByteArray,
    ): List<RappAnnouncementCandidate> =
        RappStoredPairs.served(catalog, vault).mapNotNull { stored ->
            try {
                if (stored.pairing.role != RappEndpointRole.PROXY) {
                    null
                } else {
                    RappAnnouncementCandidate(hint(stored.record), stored.peer.lastUsedMs.toULong())
                }
            } catch (_: Exception) {
                null
            } finally {
                stored.record.close()
            }
        }

    /**
     * Ends the session to [pairId] because the local user forgot the pairing.
     * Returns true when an established session carried the best-effort
     * `pairing_revoked` close and the record was destroyed; false when no
     * established session to the pairing was open (a session still in its
     * handshake is dropped).
     */
    fun closePairingRevoked(pairId: RappPairId): Boolean {
        synchronized(sessionLock) {
            pin1Custody.revokePairing(pairId)
            val pair = routed
            if (pair?.pairing?.id != pairId) return false
            val bridge = operationBridge
            if (bridge == null) {
                dropConnection()
                return false
            }
            routed = null
            closeOwn(bridge, RappCloseReason.PAIRING_REVOKED)
            val vlt = vault
            if (vlt != null) {
                RappPairRevocation.revoke(pair.pairing.id, pair.record, vlt)
            } else {
                pair.record.close()
            }
            return true
        }
    }

    /**
     * Closes the session [bridge] serves with this phone's own close of
     * [reason] and keeps its link for the requester's echo, at most
     * [CLOSE_ECHO_WAIT_MS] (section 7.1 item 7). Returns what completes once
     * the session has ended, or null when no close went out and the session
     * already ended.
     */
    private fun closeOwn(
        bridge: RappOperationBridge,
        reason: RappCloseReason,
    ): CompletableDeferred<Unit>? {
        val outcome = act(bridge) { it.closeWithReason(reason) }
        return if ((outcome as? RappBridgeOutcome.Send)?.close is RappSentClose.Own) closing else null
    }

    /**
     * The card this phone holds, or its card reader, may have changed:
     * reports both on the open session (RAPP v26.12.29 section 8.4 item 1).
     * Present is a card in the reader, from insertion until removal or the
     * reader's detachment, or an NFC card the holder added to the phone,
     * until the holder removes it; a card busy with an operation, or one
     * that did not answer an operation, stays present.
     */
    fun cardChanged() {
        synchronized(sessionLock) {
            if (isClosed) return
            val previous = routes.current
            val insertion = routes.observe(cardRoute())
            val previousReader = routes.reader
            val reader = routes.observeReader(cardReader())
            val changed = previous !== insertion || previousReader !== reader
            if (changed || (!routes.reportedOn(insertion) && !currentTravel().standalone)) {
                val sameScanner =
                    previousReader === reader && previous?.route is RappCardRoute.Nfc &&
                        insertion.route is RappCardRoute.Nfc && currentTravel().standalone
                if (!sameScanner) routes.withdrawTravel()
                if (!sameScanner || !inbox.travelCan.keepStandaloneScan()) {
                    inbox.travelCan.clear()
                    activeTravel?.withdraw()
                }
            }
            if (previous !== insertion) {
                pin1Custody.revokeRemote()
                selectedLeaf = null
                restriction = null
            }
            val bridge = operationBridge ?: return
            // Publish a brief withdrawal before a suspending signing check can miss it.
            val report = routes.report
            if (!changed && report != null && routes.reportedOn(insertion) && !publish(bridge, insertion, report)) {
                if (bridge === operationBridge) dropConnection(RappSessionFailureLog.TRANSPORT_CLOSED)
                return
            }
            scope.launch(cardStatusLane) {
                statusUpdates.withLock { reportCard(bridge, insertion, reader) }
            }
        }
    }

    private suspend fun reportCard(
        bridge: RappOperationBridge,
        insertion: RappCardLifetime.Insertion,
        reader: RappCardLifetime.Reader,
    ) {
        fun current() = bridge === operationBridge && routes.current === insertion && routes.reader === reader
        val change =
            synchronized(sessionLock) {
                if (!current()) return
                routes.changeTo(insertion)
            }
        // Confirm the identity outside the lock. A new route cannot sign
        // until its own evidence is published and a new leaf is selected.
        val interim = change?.beforeSigningCheck { currentCard() }
        val before =
            synchronized(sessionLock) {
                if (!current() || insertion.route != cardRoute()) return
                if (interim != null &&
                    !publish(bridge, insertion, RappCardReport(interim, reader.status))
                ) {
                    return
                }
                restriction
            }
        val card = currentCard(includeSigning = true)
        synchronized(sessionLock) {
            if (!current() || insertion.route != cardRoute()) return
            // Only a new positive read started after a restriction can clear it.
            if (before != null && before === restriction && card is RappOfferedCard.Present &&
                card.restoresSigning(insertion.route, before)
            ) {
                restriction = null
            }
            val limited = restriction
            val actual =
                if (limited != null && card is RappOfferedCard.Present) {
                    RappOfferedCard.Present(card.certificate, limited.availability)
                } else {
                    card
                }
            val report = RappCardReport(actual, reader.status)
            if (publish(bridge, insertion, report)) {
                cardReported?.complete(Unit)
                activeTravel?.reported()
            } else if (bridge === operationBridge) {
                dropConnection(RappSessionFailureLog.TRANSPORT_CLOSED)
            }
        }
    }

    private fun publish(
        bridge: RappOperationBridge,
        insertion: RappCardLifetime.Insertion,
        base: RappCardReport,
    ): Boolean {
        val report = base.withTravel(currentTravel())
        return routes.publish(insertion, report) {
            activeTravel?.takeUnless { report.permits(it.identity) }?.withdraw()
            val sent =
                act(
                    bridge,
                ) {
                    it.reportCardStatus(
                        report.certificateWire(),
                        report.reader,
                        report.signing,
                        travel = report.travel,
                        cardTravel = report.cardTravel,
                    )
                }
            val sentHere = sent != null && operationBridge === bridge
            if (sentHere) inbox.travelCan.checkAccess(report)
            if (sentHere && routes.report?.card != report.card) selectedLeaf = null
            sentHere
        }
    }

    private fun currentOffer(): RappOfferedCard.Present? =
        synchronized(sessionLock) {
            val current = routes.current ?: return null
            if (!routes.reportedOn(current) || current.route != cardRoute() || restriction != null) return null
            (routes.report?.card as? RappOfferedCard.Present)?.takeIf {
                it.permitsRead(current.route)
            }
        }

    private suspend fun signingOffered(): Boolean {
        val expected = selectedLeaf ?: return false
        val live = currentCard(includeSigning = true)
        return isSelected(expected) && expected.offer == live
    }

    private suspend fun currentCard(includeSigning: Boolean = false): RappOfferedCard =
        try {
            offeredCard(includeSigning)
        } catch (_: Exception) {
            RappOfferedCard.Absent
        }

    /**
     * Withdraws the service the user switched off (RAPP v26.11.2 section 4.5
     * item 3), keeping every pairing: the open session, on either transport,
     * is closed as withdrawn and waits at most [CLOSE_ECHO_WAIT_MS] for the
     * requester's echo (section 7.1 item 7); then the listener and the
     * Bluetooth server stop accepting and the advertisement stops; the
     * instance is advertised as withdrawn for a few seconds, and then
     * everything stops. The Bluetooth advertisement carries no withdrawal
     * (section 4.5 item 5). It returns at once; turning Remote Access on
     * meanwhile cancels the rest.
     */
    fun withdraw() {
        synchronized(sessionLock) {
            hintRefreshJob?.cancel()
            hintRefreshJob = null
            withdrawing = true
            val ended = operationBridge?.let { closeOwn(it, RappCloseReason.SERVICE_WITHDRAWN) }
            if (ended == null) {
                dropConnection()
                stopAccepting()
                return
            }
            withdrawalJob?.cancel()
            withdrawalJob =
                scope.launch {
                    ended.await()
                    synchronized(sessionLock) { if (withdrawing) stopAccepting() }
                }
        }
    }

    /** Stops accepting connections and advertises the withdrawn record (section 4.5 item 3, steps 2 to 4). */
    private fun stopAccepting() {
        synchronized(sessionLock) {
            bleServer?.stopAdvertising()
            val listener = activeListener
            val vlt = vault
            val instance = listener?.registeredName
            if (listener == null || vlt == null || instance == null) {
                stopListening()
                return
            }
            val now = StreamRendezvousName.nowUnixSeconds().toULong()
            val withdrawn =
                try {
                    StreamRendezvousName.attributes(
                        rappWithdrawnRecord(announcementCandidates(vlt) { it.withdrawalHint(instance, now) }),
                    )
                } catch (_: Exception) {
                    null
                }
            if (withdrawn == null) {
                stopListening()
                return
            }
            listener.withdraw(withdrawn)
            withdrawalJob?.cancel()
            withdrawalJob =
                scope.launch {
                    delay(WITHDRAWN_ANNOUNCEMENT_MS)
                    synchronized(sessionLock) { if (activeListener === listener) stopListening() }
                }
        }
    }

    fun stopListening() {
        synchronized(sessionLock) {
            pin1Custody.revokeRemote()
            RappCustodianService.stop(context)
            sessionRouting?.close()
            sessionRouting = null
            hintRefreshJob?.cancel()
            hintRefreshJob = null
            dropConnection()
            stopBluetooth()
            activeListener?.close()
            activeListener = null
            announcedInstance = null
            vault = null
            withdrawing = false
        }
    }

    /** Drops the connected computer and publishes the listener afresh. */
    fun disconnectClient() {
        synchronized(sessionLock) {
            dropConnection()
            activeListener?.close()
            val vlt = vault
            if (vlt != null && !isClosed) {
                startListening(vlt)
            }
        }
    }

    /**
     * Serves over Bluetooth beside the listener, once the holder allowed it
     * (`BLUETOOTH_ADVERTISE`, `BLUETOOTH_CONNECT`); without the permission
     * the phone serves over the stream alone. The server publishes the RAPP
     * service once and advertises while the phone serves, and follows the
     * Bluetooth radio on and off by itself.
     */
    fun serveBluetooth() {
        synchronized(sessionLock) {
            if (isClosed || withdrawing || activeListener == null || bleServer != null) return
            if (!RappBleGattServer.permitted(context)) {
                AppTrace.rappBleServer(RappBleServerStep.PERMISSION_MISSING)
                return
            }
            lateinit var server: RappBleGattServer
            server =
                RappBleGattServer(
                    context,
                    admits = { preamble, link -> admitBluetooth(server, preamble, link) },
                    onEvent = { event -> bluetoothEvent(server, event) },
                )
            bleServer = server
            server.start()
        }
    }

    /**
     * The holder answered the permissions turning Remote Access on asked for
     * ([answers] maps each asked permission to whether it was granted). With
     * nearby devices granted the phone serves over Bluetooth too; declined, it
     * serves over the stream alone, and the debug trace says so.
     */
    fun bluetoothPermissionsAnswered(answers: Map<String, Boolean>) {
        if (RappBleGattServer.PERMISSIONS.any { answers[it] == false }) {
            AppTrace.rappBleServer(RappBleServerStep.PERMISSION_DENIED)
        }
        serveBluetooth()
    }

    private fun stopBluetooth() {
        bleServer?.cancel()
        bleServer = null
    }

    /**
     * Admits the routing preamble of [link] on [server]'s lane: a session
     * preamble routed to a pairing this phone serves (section 2.2.1), within
     * the pre-authentication bound (section 3.3 item 6) and the one-session
     * rule (CC-67). The session opens here; its handshake must complete
     * within [BLUETOOTH_HANDSHAKE_DEADLINE_MS].
     */
    private fun admitBluetooth(
        server: RappBleGattServer,
        preamble: ByteArray,
        link: RappBleLink,
    ): Boolean {
        synchronized(sessionLock) {
            val vlt = vault
            val transport = RappServedTransport.Bluetooth(link)
            val refusal =
                when {
                    bleServer !== server || vlt == null || withdrawing || isClosed -> RappDialRefusal.NOT_SERVING
                    else -> null
                }
            if (refusal != null || vlt == null) {
                AppTrace.rappDialRefused(
                    transport.profile,
                    refusal ?: RappDialRefusal.NOT_SERVING,
                    RappSessionFailureLog.UNKNOWN_PAIRING,
                )
                return false
            }
            val pair = admitRouted(vlt, transport.profile, preamble) ?: return false
            if (!admit(pair, transport)) {
                pair.record.close()
                return false
            }
            if (!open(vlt, pair, transport)) return false
            val peer = RappSessionFailureLog.peerName(pair.record)
            handshakeDeadlineJob =
                scope.launch {
                    delay(BLUETOOTH_HANDSHAKE_DEADLINE_MS)
                    synchronized(sessionLock) {
                        if (served == transport && operationBridge == null) {
                            AppTrace.rappDialRefused(transport.profile, RappDialRefusal.HANDSHAKE_DEADLINE, peer)
                            dropConnection()
                        }
                    }
                }
            return true
        }
    }

    /** One event of [server]'s links, on its lane. */
    private fun bluetoothEvent(
        server: RappBleGattServer,
        event: RappBleGattEvent,
    ) {
        AppTrace.rappBleLink(event)
        synchronized(sessionLock) {
            if (bleServer !== server) return
            when (event) {
                is RappBleGattEvent.Frame -> {
                    if (served ==
                        RappServedTransport.Bluetooth(event.link)
                    ) {
                        vault?.let { sessionFrame(it, event.frame) }
                    }
                }

                is RappBleGattEvent.Closed -> {
                    if (served == RappServedTransport.Bluetooth(event.link)) {
                        logSessionClosed(RappSessionFailureLog.TRANSPORT_CLOSED)
                        endSession()
                    }
                }

                is RappBleGattEvent.Subscribed, is RappBleGattEvent.Routed, is RappBleGattEvent.Unsubscribed -> {}
            }
        }
    }

    /**
     * One event of the stream listener, which holds one connection at a
     * time. A connection that comes or goes ends only a session the stream
     * carries; a session on Bluetooth is not the stream's to end.
     */
    private fun handleRelayEvent(event: StreamRelayEvent) {
        synchronized(sessionLock) {
            when (event) {
                is StreamRelayEvent.Connected -> {
                    if (served == RappServedTransport.Stream) {
                        logSessionClosed(RappSessionFailureLog.SUPERSEDED)
                        endSession()
                    }
                }

                is StreamRelayEvent.Frame -> {
                    val vlt = vault ?: return
                    when (served) {
                        RappServedTransport.Stream -> sessionFrame(vlt, event.data)
                        else -> routeStream(vlt, event.data)
                    }
                }

                is StreamRelayEvent.Disconnected, is StreamRelayEvent.Error -> {
                    val detail =
                        if (event is StreamRelayEvent.Error) {
                            event.cause.javaClass.simpleName
                        } else {
                            "stream disconnected"
                        }
                    if (served == RappServedTransport.Stream) {
                        logSessionClosed(RappSessionFailureLog.TRANSPORT_CLOSED + ": " + detail)
                        endSession()
                    } else {
                        AppTrace.rappConnectionDropped(
                            detail,
                            RappSessionFailureLog.UNKNOWN_PAIRING,
                            RappSessionFailureLog.NETWORK_TRANSPORT,
                        )
                    }
                }
            }
        }
    }

    /** One frame of the session [served] carries: the handshake first, then the established session. */
    private fun sessionFrame(
        vault: AndroidRappVault,
        data: ByteArray,
    ) {
        val bridge = operationBridge
        if (bridge != null) {
            receive(bridge, data)
            return
        }
        val session = sessionBridge
        val pair = routed
        when {
            session == null || pair == null -> dropConnection()
            else -> handshake(session, pair, data)
        }
    }

    /**
     * The stream connection's first frame must be the session preamble of a
     * served pairing, which alone counts against the pre-authentication
     * bound (section 3.3 item 6), and the session this phone serves must
     * admit it;
     * anything else closes the connection unanswered and changes no stored
     * state (RAPP v26.11.2 section 2.2.1).
     */
    private fun routeStream(
        vault: AndroidRappVault,
        preamble: ByteArray,
    ) {
        val transport = RappServedTransport.Stream
        if (withdrawing) {
            AppTrace.rappDialRefused(
                transport.profile,
                RappDialRefusal.NOT_SERVING,
                RappSessionFailureLog.UNKNOWN_PAIRING,
            )
            activeListener?.disconnectClient()
            return
        }
        val pair = admitRouted(vault, transport.profile, preamble)
        if (pair == null) {
            activeListener?.disconnectClient()
            return
        }
        if (!admit(pair, transport)) {
            pair.record.close()
            activeListener?.disconnectClient()
            return
        }
        open(vault, pair, transport)
    }

    /**
     * The served pairing [preamble] routes to on [profile], admitted under
     * the pre-authentication bound; null when it routes to none or the bound
     * refuses it.
     */
    private fun admitRouted(
        vault: AndroidRappVault,
        profile: RappTransportProfile,
        preamble: ByteArray,
    ): RappStoredPair? {
        var routedName = RappSessionFailureLog.UNKNOWN_PAIRING
        return dialGate.admit(
            nowMonotonicMs = RappClock.monotonicMs(),
            route = {
                routeServed(vault, profile, preamble)?.also { routedName = RappSessionFailureLog.peerName(it.record) }
            },
            release = { it.record.close() },
            onRateLimited = { AppTrace.rappDialRefused(profile, RappDialRefusal.RATE_LIMITED, routedName) },
        )
    }

    /** The served pairing [preamble] routes to on [profile], or null when it routes to none. */
    private fun routeServed(
        vault: AndroidRappVault,
        profile: RappTransportProfile,
        preamble: ByteArray,
    ): RappStoredPair? {
        val pairs = RappStoredPairs.served(catalog, vault)
        val record =
            try {
                sessionRouting?.route(profile, preamble, pairs.map { it.record })
            } catch (_: Exception) {
                null
            }
        val pair = pairs.firstOrNull { it.record === record }
        pairs.filter { it !== pair }.forEach { it.record.close() }
        if (pair == null) {
            AppTrace.rappDialRefused(profile, RappDialRefusal.NO_PAIRING, RappSessionFailureLog.UNKNOWN_PAIRING)
        }
        return pair
    }

    /**
     * Whether a dial routed to [pair] on [transport] gets the session (CC-67).
     * An idle session it may take is ended and its transport closed; a busy
     * one is never displaced (UCA-66).
     */
    private fun admit(
        pair: RappStoredPair,
        transport: RappServedTransport,
    ): Boolean {
        val verdict =
            RappSessionAdmission.decide(
                incoming = pair.pairing.id,
                serving = routed?.pairing?.id,
                idleSinceMs = idleSinceMs(),
                nowMs = RappClock.monotonicMs().toLong(),
            )
        when (verdict) {
            RappSessionAdmission.ADMIT -> {}

            RappSessionAdmission.REFUSE_BUSY -> {
                AppTrace.rappDialRefused(
                    transport.profile,
                    RappDialRefusal.BUSY,
                    RappSessionFailureLog.peerName(pair.record),
                )
            }

            RappSessionAdmission.REFUSE_HELD -> {
                AppTrace.rappDialRefused(
                    transport.profile,
                    RappDialRefusal.HELD,
                    RappSessionFailureLog.peerName(pair.record),
                )
            }
        }
        if (!verdict.admits) return false
        if (served != null) dropConnection(RappSessionFailureLog.SUPERSEDED)
        return true
    }

    /** When the open session went idle; null while none is established or it carries an operation. */
    private fun idleSinceMs(): Long? =
        if (operationBridge == null || operationJob?.isCompleted == false) {
            null
        } else {
            maxOf(establishedAtMs, lastOperationEndedMs)
        }

    /** Opens the session [pair] routed on [transport]; false when the bridge could not begin. */
    private fun open(
        vault: AndroidRappVault,
        pair: RappStoredPair,
        transport: RappServedTransport,
    ): Boolean {
        served = transport
        routed = pair
        return try {
            sessionBridge = RappSessionBridge.beginProxy(pair.record, vault, transport.profile.profileName)
            true
        } catch (_: Exception) {
            dropConnection(RappSessionFailureLog.SESSION_OPEN_FAILED)
            false
        }
    }

    /**
     * Answers the requester's `Noise_KK` message and opens the session with
     * `session.ready` (section 6.3, section 7.1 item 5). Any failure before
     * authentication closes the connection and changes nothing stored.
     */
    private fun handshake(
        session: RappSessionBridge,
        pair: RappStoredPair,
        data: ByteArray,
    ) {
        try {
            session.readHandshakeFrame(data)
            send(session.writeHandshakeFrame())
            if (!session.handshakeComplete()) return
            session.enterAuthentication()
            val nonce = ByteArray(RANDOM_BYTE_COUNTS.sessionReadyNonce.toInt()).also(SecureRandom()::nextBytes)
            try {
                send(session.sendReady(nonce, RappLocalName.of(context).text))
            } finally {
                nonce.fill(ERASED)
            }
            session.enterEstablished()
            establish(session, pair)
        } catch (_: Exception) {
            dropConnection(RappSessionFailureLog.HANDSHAKE_PROTOCOL_FAILURE)
        }
    }

    /** The session is established. */
    private fun establish(
        session: RappSessionBridge,
        pair: RappStoredPair,
    ) {
        if (served == RappServedTransport.Stream) activeListener?.clearSocketTimeout()
        handshakeDeadlineJob?.cancel()
        handshakeDeadlineJob = null
        establishedAtMs = RappClock.monotonicMs().toLong()
        val bridge = RappOperationBridge.beginProxy(session, MAXIMUM_OPERATION_LIFETIME_MS, RappClock.monotonicMs())
        cardReported = CompletableDeferred()
        selectedLeaf = null
        routes.endSession()
        travelConnection = TravelConnection()
        operationBridge = bridge
        startLivenessLoop(bridge)
        cardChanged()
        catalog.markUsed(pair.peer.pairIdHex, System.currentTimeMillis())
        _connectedPeer.value = pair.peer
        AppTrace.rappPairingCompleted()
    }

    /** Queues one frame on the connection, before the session's bridge exists. */
    private fun send(frame: ByteArray) {
        synchronized(sessionLock) { transportSend(frame) }
    }

    /** Queues [frame] on the transport that carries the session. */
    private fun transportSend(
        frame: ByteArray,
        delivery: TravelDelivery? = null,
    ) {
        when (val transport = served) {
            RappServedTransport.Stream -> {
                (activeListener ?: throw IOException("listener closed")).send(frame, delivery)
            }

            is RappServedTransport.Bluetooth -> {
                val server = bleServer ?: throw IOException("server closed")
                server.send(transport.link, frame, delivery)
            }

            null -> {
                throw IOException("no session")
            }
        }
    }

    /** Closes [transport], the stream connection or the Bluetooth link, once its queued frames are out. */
    private fun closeTransport(transport: RappServedTransport?) {
        when (transport) {
            RappServedTransport.Stream -> {
                activeListener?.disconnectClient()
            }

            is RappServedTransport.Bluetooth -> {
                bleServer?.close(transport.link)
            }

            null -> {}
        }
    }

    /**
     * Runs one call on the session's bridge, types its action at the binding
     * border, and queues the frame it sealed, so frames leave in the order
     * the bridge sealed them. A close ends the session here (section 7.1
     * item 7): the echo of the requester's close goes out and the session
     * ends on the reason received; this phone's own close keeps the link
     * until the echo arrives or [CLOSE_ECHO_WAIT_MS] passes, and its
     * transport closes after the frames queued before. Null when [bridge]
     * no longer serves the session or the call failed.
     */
    private fun act(
        bridge: RappOperationBridge,
        delivery: TravelDelivery? = null,
        call: (RappOperationBridge) -> RappBridgeAction,
    ): RappBridgeOutcome? {
        synchronized(sessionLock) {
            if (bridge !== operationBridge) return null
            val outcome =
                try {
                    RappBridgeOutcome.from(call(bridge))
                } catch (_: Exception) {
                    return null
                }
            if (outcome is RappBridgeOutcome.Send) {
                outcome.interrupted?.let { interruptReportedOperation(it.operationId) }
                val queued =
                    outcome.transmit(
                        failed = { echo ->
                            delivery?.finish(false)
                            if (echo != null) {
                                sessionClosed(echo.reason)
                            } else {
                                dropConnection(RappSessionFailureLog.TRANSPORT_CLOSED)
                            }
                        },
                        send = { transportSend(it, delivery) },
                    )
                if (!queued) return null
            }
            when (outcome) {
                is RappBridgeOutcome.Closed -> {
                    sessionClosed(outcome.reason)
                }

                is RappBridgeOutcome.CloseAcknowledged -> {
                    acknowledged(outcome.reason)
                }

                is RappBridgeOutcome.Send -> {
                    sent(bridge, outcome.close)
                }

                else -> {}
            }
            return outcome
        }
    }

    /**
     * A frame went out on the session [bridge] serves, ending it with
     * [close]: the echo of the requester's close ends the session on the
     * reason received; this phone's own close waits for its echo.
     */
    private fun sent(
        bridge: RappOperationBridge,
        close: RappSentClose?,
    ) {
        when (close) {
            null -> {}

            is RappSentClose.Echo -> {
                sessionClosed(close.reason)
            }

            is RappSentClose.Own -> {
                // Every operation of the session is over with the close; only the link waits.
                operationJob?.cancel()
                operationJob = null
                dismissInbox()
                ownCloseReason = close.reason
                closing = CompletableDeferred()
                closeEchoDeadlineJob?.cancel()
                closeEchoDeadlineJob =
                    scope.launch {
                        delay(CLOSE_ECHO_WAIT_MS)
                        synchronized(sessionLock) { if (bridge === operationBridge) dropConnection() }
                    }
            }
        }
    }

    /**
     * The requester's close with [reason] acknowledged this phone's own: its
     * echo, or a close that crossed it, which is acted on as any received
     * close (section 7.1 item 7).
     */
    private fun acknowledged(reason: RappCloseReason) {
        if (reason == ownCloseReason) dropConnection() else sessionClosed(reason)
    }

    /**
     * The session closed, and with it its operation and any prompt for it.
     * A requester that forgot this phone closes it with `pairing_revoked`,
     * and the pairing is revoked here at once, even if its echo failed
     * (RAPP v26.11.2 section 4.6 item 4). One that withdrew closes it with
     * `service_withdrawn` and the pairing stays (section 4.5 item 9).
     */
    private fun sessionClosed(reason: RappCloseReason?) {
        when (reason) {
            RappCloseReason.SERVICE_WITHDRAWN -> {
                val transport = served
                if (transport != null) {
                    AppTrace.rappPeerWithdrew(
                        RappSessionFailureLog.peerName(routed?.record),
                        RappSessionFailureLog.transportLabel(transport.profile),
                    )
                }
            }

            RappCloseReason.PROTOCOL_VIOLATION -> {
                logSessionClosed(RappSessionFailureLog.PROTOCOL_VIOLATION)
            }

            RappCloseReason.PAIRING_REVOKED -> {
                logSessionClosed(RappSessionFailureLog.peerClose(reason))
            }

            else -> {}
        }
        val pair = routed.takeIf { reason == RappCloseReason.PAIRING_REVOKED }
        if (pair != null) {
            pin1Custody.revokePairing(pair.pairing.id)
            routed = null
        }
        dropConnection()
        val vlt = vault ?: return
        if (pair != null) {
            RappPairRevocation.revoke(pair, catalog, vlt)
            pairingsChanged()
        }
    }

    /**
     * Decrypts one frame of the established session. A frame that does not
     * authenticate closes the session; the pairing stays (section 10.1 item
     * 2).
     */
    private fun receive(
        bridge: RappOperationBridge,
        data: ByteArray,
    ) {
        val received = RappClock.monotonicMs()
        when (val outcome = act(bridge) { it.receiveFrame(data, received) }) {
            null -> {
                if (bridge === operationBridge) dropConnection(RappSessionFailureLog.PROTOCOL_VIOLATION)
            }

            is RappBridgeOutcome.Admitted -> {
                operationDeadline = received + MAXIMUM_OPERATION_LIFETIME_MS
                startOperation(bridge, outcome.operationId)
            }

            is RappBridgeOutcome.PeerNamed -> {
                peerNamed(outcome.name)
            }

            else -> {}
        }
    }

    /**
     * The computer named itself in its `session.hello`; the pair record holds
     * the name, and the list of paired computers and the PIN prompts show it
     * (section 4.3 item 4).
     */
    private fun peerNamed(name: RappDisplayName) {
        val pair = routed ?: return
        catalog.updateDisplayName(pair.peer.pairIdHex, name.text)
        val connected = _connectedPeer.value
        if (connected?.pairIdHex == pair.peer.pairIdHex) {
            _connectedPeer.value = connected.copy(displayName = name.text)
        }
    }

    /** Pings after 5 seconds of silence, ends the session after 30, and cancels operations past their deadline. */
    private fun startLivenessLoop(bridge: RappOperationBridge) {
        livenessJob?.cancel()
        livenessJob =
            scope.launch(Dispatchers.IO) {
                val random = SecureRandom()
                while (isActive && bridge === operationBridge) {
                    delay(LIVENESS_POLL_INTERVAL_MS)
                    if (keyguard.isLocked) inbox.travelCan.background()
                    val challenge = ByteArray(RANDOM_BYTE_COUNTS.livenessChallenge.toInt()).also(random::nextBytes)
                    val polled =
                        try {
                            act(bridge) { it.pollLiveness(RappClock.monotonicMs(), challenge) }
                        } finally {
                            challenge.fill(ERASED)
                        }
                    if (polled == null) {
                        synchronized(sessionLock) {
                            if (bridge === operationBridge) dropConnection(RappSessionFailureLog.TRANSPORT_CLOSED)
                        }
                        break
                    }
                    if (act(bridge) { it.expireDue(RappClock.monotonicMs()) } is RappBridgeOutcome.Send) {
                        operationExpired()
                    }
                }
            }
    }

    /** The live operation passed its deadline before the card was commanded; its result already went out. */
    private fun operationExpired() {
        operationJob?.cancel()
        operationJob = null
        dismissInbox()
    }

    /** The engine already sealed the terminal. Withdraw only that operation's prompt and worker. */
    private fun interruptReportedOperation(id: RappOperationId) {
        if (runningOperation != id) return
        inbox.travelCan.clear()
        operationJob?.cancel()
        operationJob = null
        runningOperation = null
        activeTravel?.takeIf { it.requestId == id.key }?.revoke()
        scope.launch(Dispatchers.Main) { inbox.dismiss(id.key) }
    }

    /**
     * Forgets the session: every operation of it is over (section 8.1 item
     * 3). A card command in flight is never interrupted; it runs to the
     * card's answer, which nothing delivers. An established session's end is
     * recorded as its pairing's session time (section 4.6 item 5).
     */
    private fun endSession() {
        synchronized(sessionLock) {
            livenessJob?.cancel()
            livenessJob = null
            operationJob?.cancel()
            operationJob = null
            handshakeDeadlineJob?.cancel()
            handshakeDeadlineJob = null
            closeEchoDeadlineJob?.cancel()
            closeEchoDeadlineJob = null
            closing?.complete(Unit)
            closing = null
            ownCloseReason = null
            served = null
            val bridge = operationBridge
            operationBridge = null
            bridge?.close()
            sessionBridge?.close()
            sessionBridge = null
            val pair = routed
            routed = null
            pair?.record?.close()
            cardReported = null
            selectedLeaf = null
            routes.endSession()
            lastReadAuthCertDer = null
            _connectedPeer.value = null
            dismissInbox()
        }
    }

    /**
     * Logs the served session's failure with the paired device and its
     * transport. Nothing is logged while no transport serves a session.
     */
    private fun logSessionClosed(cause: String) {
        val transport = served ?: return
        AppTrace.rappSessionClosed(
            cause,
            RappSessionFailureLog.peerName(routed?.record),
            RappSessionFailureLog.transportLabel(transport.profile),
        )
    }

    /**
     * Closes the session's transport and ends the session; the pairing stays.
     * A non-null [cause] logs the served session's failure first.
     */
    private fun dropConnection(cause: String? = null) {
        synchronized(sessionLock) {
            if (cause != null) logSessionClosed(cause)
            val transport = served
            endSession()
            closeTransport(transport)
        }
    }

    /** The name the computer of the open session last gave itself, as its pair record holds it (section 4.3 item 4). */
    private fun requesterName(): String =
        routed?.let { pair ->
            try {
                pair.record.metadata().peerDisplayName
            } catch (_: Exception) {
                null
            }
        } ?: _connectedPeer.value?.displayName.orEmpty()

    // --- Operations ---------------------------------------------------------

    /**
     * Runs one operation once the session carried its first `card.status`:
     * it takes the card in its turn, then asks for the PIN it needs or, for a
     * read, goes straight to the card (section 8.2).
     */
    private fun startOperation(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
    ) {
        runningOperation = operationId
        val travel = routes.captureTravel(cardRoute(), captureTravel)
        val reported = cardReported
        operationJob =
            scope.launch(Dispatchers.IO) {
                try {
                    reported?.await()
                    holdCard(bridge, operationId) {
                        when (
                            val next =
                                act(bridge) { it.prerequisitesComplete(operationId.toWire(), RappClock.monotonicMs()) }
                        ) {
                            is RappBridgeOutcome.AwaitApproval -> {
                                authorize(bridge, operationId, next.request, travel)
                            }

                            is RappBridgeOutcome.ExecuteRead -> {
                                inbox.travelCan.clear()
                                read(bridge, operationId, next.request)
                            }

                            else -> {
                                inbox.travelCan.clear()
                            }
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    act(bridge) { it.operationFailed(operationId.toWire()) }
                } finally {
                    lastOperationEndedMs = RappClock.monotonicMs().toLong()
                }
            }
    }

    /**
     * Runs [block] while the operation holds the card. An operation that
     * finds the card held by another session's operation is told it is
     * queued, once, and waits its turn (section 8.2 item 2); one that waits
     * only for its own session's previous operation to finish is not.
     */
    private suspend fun holdCard(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        block: suspend () -> Unit,
    ) {
        if (!card.tryLock()) {
            if (cardHolder !== bridge) {
                act(bridge) { it.reportProgress(operationId.toWire(), RappProgressEvent.QUEUED) }
            }
            card.lock()
        }
        cardHolder = bridge
        try {
            block()
        } catch (failure: Exception) {
            // Prerequisites or unlock can fail before the prompt takes ownership.
            // The next operation must not inherit that entry once we release the card.
            inbox.travelCan.clear()
            throw failure
        } finally {
            cardHolder = null
            card.unlock()
        }
    }

    private suspend fun authorize(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest,
        travel: RappCardLifetime.TravelAdmission?,
    ) {
        AppTrace.rappOperationReceived(request.javaClass.simpleName)
        if (request !is RappRequest.ReadTravel) inbox.travelCan.clear()
        when (request) {
            is RappRequest.ReadTravel -> {
                readTravel(bridge, operationId, request, travel)
            }

            is RappRequest.WebEidAuthenticate -> {
                webEidAuthenticate(bridge, operationId, request)
            }

            is RappRequest.BrowserAuthenticate -> {
                authenticate(bridge, operationId, request)
            }

            is RappRequest.SignDocument -> {
                signDocuments(
                    bridge,
                    operationId,
                    request.keyProfile,
                    request.algorithm,
                    listOf(request.document),
                    request.containedFiles,
                ) {
                    it.completeSignature(operationId.toWire(), single())
                }
            }

            is RappRequest.BatchSignDocuments -> {
                signDocuments(
                    bridge,
                    operationId,
                    request.keyProfile,
                    request.algorithm,
                    request.documents,
                    containedFiles = emptyList(),
                ) {
                    it.completeBatch(operationId.toWire())
                }
            }

            RappRequest.InspectCard,
            RappRequest.ReadIdentity,
            RappRequest.ReadAuthenticationCertificate,
            RappRequest.ReadSignatureCertificate,
            -> {
                fail(bridge, operationId, RappCardFailure.OPERATION_FAILED)
            }
        }
    }

    private suspend fun readTravel(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest.ReadTravel,
        travel: RappCardLifetime.TravelAdmission?,
    ) {
        fun refuse(failure: RappCardFailure) {
            inbox.travelCan.clear()
            fail(bridge, operationId, failure)
        }

        if (travel == null || routes.travelSource(cardRoute(), request.identity) == null) {
            return refuse(RappCardFailure.UNSUPPORTED)
        }

        fun sameSource() = travel.live(cardRoute(), request.identity)
        if (!sameSource()) return refuse(RappCardFailure.CARD_ERROR)
        awaitUnlock(bridge, operationId, RappAuthAction.TRAVEL)
        if (!sameSource()) return refuse(RappCardFailure.CARD_ERROR)
        requestTravelApproval(bridge, operationId, request, travel.source, ::sameSource)
    }

    private suspend fun requestTravelApproval(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest.ReadTravel,
        source: RappCardLifetime.Insertion,
        sameSource: () -> Boolean,
    ) {
        val operation = currentCoroutineContext()
        val wire = operationId.toWire()
        val shown = CompletableDeferred<Boolean>()
        val answer = Channel<TravelResult?>(capacity = 1, onUndeliveredElement = { it?.close() })

        val deadline = bridge.travelConsentDeadlineMs(wire)
        val requester = RappDisplayText.inert(requesterName())
        check(requester.isNotBlank())
        lateinit var prompt: TravelApproval

        fun live() =
            operation.isActive && bridge === operationBridge && !keyguard.isLocked &&
                prompt.liveIn(inbox.isForeground) &&
                (!prompt.requiresRegistration || source.route == cardRoute()) &&
                sameSource() && RappClock.monotonicMs() < deadline

        // Check before sealing. A status already queued must stay ahead of the terminal
        // response in sequence. Only image and result frames use revocable delivery.
        fun report(call: (RappOperationBridge) -> RappBridgeAction): Boolean =
            act(bridge) {
                check(live())
                call(it)
            } is RappBridgeOutcome.Send

        prompt =
            TravelApproval(
                operationId.key,
                requester,
                request.identity,
                request.fields,
                access = inbox.travelCan,
                shown = {
                    if (!live()) {
                        prompt.revoke()
                    } else if (!shown.isCompleted) {
                        shown.complete(report { it.reportProgress(wire, RappProgressEvent.CONSENT_SHOWN) })
                    }
                },
                approve = {
                    if (!inbox.isForeground || !live() || !shown.await()) {
                        false
                    } else {
                        val command = approve(bridge, operationId) as? RappRequest.ReadTravel
                        command?.fields == request.fields && command.identity == request.identity
                    }
                },
                authorized = ::live,
                waiting = { waiting ->
                    val event = if (waiting) RappProgressEvent.WAITING_FOR_CARD else RappProgressEvent.CARD_WAIT_ENDED
                    report { it.reportProgress(wire, event) }
                },
                progress = { accepted, total ->
                    report {
                        it.reportTravelProgress(wire, accepted.toULong(), total.toULong(), RappClock.monotonicMs())
                    }
                },
                complete = { result ->
                    if (answer.trySend(result).isFailure) result?.close()
                },
            )
        try {
            synchronized(sessionLock) {
                check(live())
                prompt.access.begin(prompt, source, travelConnection)
                activeTravel = prompt
            }
            withContext(Dispatchers.Main) {
                if (live()) inbox.askTravel(prompt) else prompt.revoke()
            }
            val result = answer.receive()
            if (result == null || !live()) {
                result?.close()
                return failTravel(bridge, operationId, prompt)
            }
            result.use { read -> sendTravel(bridge, operationId, read, prompt) }
        } finally {
            synchronized(sessionLock) {
                if (activeTravel === prompt) activeTravel = null
            }
            prompt.revoke()
            answer.cancel()
            shown.cancel()
            withContext(NonCancellable + Dispatchers.Main) {
                if (inbox.travel === prompt) inbox.dismiss(operationId.key)
            }
        }
    }

    private suspend fun failTravel(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        prompt: TravelApproval,
    ) {
        val failure = prompt.failure()
        val operation = currentCoroutineContext()
        synchronized(sessionLock) {
            if (operation.isActive && runningOperation == operationId &&
                act(bridge) { it.expireDue(RappClock.monotonicMs()) } is RappBridgeOutcome.Idle
            ) {
                fail(bridge, operationId, failure)
            }
        }
    }

    /** At most one sealed response frame may wait on the transport at a time. */
    private suspend fun sendTravel(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        read: TravelResult,
        prompt: TravelApproval,
    ) {
        val document = read.toRappDocument(prompt.fields)
        val startedNs = System.nanoTime()
        val live = prompt.authorized
        val wire = operationId.toWire()
        var first = true
        var expired = false
        do {
            val delivery = prompt.prepareDelivery()
            val action =
                act(bridge, delivery) {
                    check(live())
                    val now = RappClock.monotonicMs()
                    // An encrypted expiry terminal is also a final Send. Decide at the same
                    // instant, under the same lock, before asking Core to seal a success.
                    val due = it.expireDue(now)
                    expired = due.kind != RappBridgeActionKind.NO_ACTION
                    when {
                        expired -> due
                        first -> it.completeTravel(wire, document, now)
                        else -> it.nextTravelFrame(wire, now)
                    }
                } as? RappBridgeOutcome.Send
            if (action == null) {
                if (live()) prompt.validationFailed()
                return failTravel(bridge, operationId, prompt)
            }
            if (!delivery.await()) {
                // A sealed but undelivered sequence number cannot be skipped.
                synchronized(sessionLock) {
                    if (operationBridge === bridge) dropConnection(RappSessionFailureLog.TRANSPORT_CLOSED)
                }
                return
            }
            first = false
        } while (action.moreTravelFrames)
        prompt.delivered(success = !expired, read = read)
        if (!expired) AppTrace.rappOperationCompleted("travel_transfer", elapsedMicros(startedNs))
    }

    /** Ends the operation with [failure], telling the holder when the retry floor refused (section 10.2). */
    private fun fail(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        failure: RappCardFailure,
    ) {
        AppTrace.rappOperationFailed("remote_operation", failure.name)
        when (failure) {
            RappCardFailure.RETRY_FLOOR -> {
                scope.launch(Dispatchers.Main) { inbox.tell(R.string.rapp_retry_floor) }
            }

            RappCardFailure.PIN1_BLOCKED -> {
                scope.launch(Dispatchers.Main) { inbox.tell(R.string.pin1_blocked) }
            }

            RappCardFailure.PIN2_BLOCKED -> {
                scope.launch(Dispatchers.Main) { inbox.tell(R.string.pin2_blocked) }
            }

            RappCardFailure.PIN2_CHANGE_REQUIRED -> {
                scope.launch(Dispatchers.Main) { inbox.tell(R.string.pin2_change_required_before_signing) }
            }

            RappCardFailure.USER_CANCELLED,
            RappCardFailure.CARD_ERROR,
            RappCardFailure.UNSUPPORTED,
            RappCardFailure.OPERATION_FAILED,
            -> {}
        }
        val wire = operationId.toWire()
        act(bridge) {
            when (failure) {
                RappCardFailure.USER_CANCELLED -> it.deny(wire)

                RappCardFailure.RETRY_FLOOR,
                RappCardFailure.PIN1_BLOCKED,
                RappCardFailure.PIN2_BLOCKED,
                RappCardFailure.PIN2_CHANGE_REQUIRED,
                -> it.retryFloor(wire)

                RappCardFailure.CARD_ERROR -> it.cardError(wire)

                RappCardFailure.UNSUPPORTED -> it.requestInvalidOrUnsupported(wire)

                RappCardFailure.OPERATION_FAILED -> it.operationFailed(wire)
            }
        }
    }

    /**
     * Applies the holder's approval and returns the one card command it
     * releases; null when the operation expired and its result already went
     * out.
     */
    private fun approve(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
    ): RappRequest? {
        AppTrace.rappOperationApproved()
        val command = act(bridge) { it.approve(operationId.toWire(), RappClock.monotonicMs()) }
        return (command as? RappBridgeOutcome.ExecuteCommand)?.request
    }

    private fun reportConsentShown(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
    ) {
        scope.launch(Dispatchers.IO) {
            act(bridge) { it.reportProgress(operationId.toWire(), RappProgressEvent.CONSENT_SHOWN) }
        }
    }

    /**
     * Asks the holder for PIN 1 on this phone; null when the holder declines.
     * The prompt names the computer. Entering the PIN is the holder's consent, reported
     * once the operation's first prompt is on screen when [firstPrompt]
     * (section 8.2 item 3); a prompt after a wrong PIN says so to the holder
     * and reports nothing, so the Requester learns nothing of it (section
     * 10.2).
     */
    private suspend fun askPin1(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        wrongPin: RappCardAnswer.WrongPin?,
        firstPrompt: Boolean,
        origin: String? = null,
    ): Pin1Submission? {
        awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH)
        val answer = CompletableDeferred<Pin1Submission?>()
        var delivered = false
        try {
            val pin =
                try {
                    withContext(Dispatchers.Main) {
                        inbox.askBrowserAuth(
                            requestId = operationId.key,
                            requester = requesterName(),
                            origin = origin,
                            onApproved = { pin -> if (!answer.complete(pin)) pin.close() },
                            onDenied = { answer.complete(null) },
                            onShown = { if (firstPrompt) reportConsentShown(bridge, operationId) },
                            wrongPin = wrongPin,
                        )
                    }
                    answer.await()
                } finally {
                    answer.cancel()
                    withContext(NonCancellable + Dispatchers.Main) { inbox.dismiss(operationId.key) }
                }
            delivered = true
            return pin
        } finally {
            // Cancellation can win after approval, including while dismissing the prompt.
            if (!delivered && !answer.isCancelled) {
                withContext(NonCancellable) { answer.await()?.close() }
            }
        }
    }

    /**
     * Asks the holder for PIN 2 over the documents [names] on this phone,
     * with the files of a package in [containedFiles]; see [askPin1].
     */
    private suspend fun askPin2(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        names: List<String>,
        containedFiles: List<String>,
        wrongPin: RappCardAnswer.WrongPin?,
        firstPrompt: Boolean,
    ): Pin2Submission? {
        awaitUnlock(bridge, operationId, RappAuthAction.DOCUMENT_SIGN)
        if (selectedLeaf == null || !signingOffered()) {
            fail(bridge, operationId, RappCardFailure.CARD_ERROR)
            throw CancellationException("Signing offer ended")
        }
        val answer = CompletableDeferred<Pin2Submission?>()
        withContext(Dispatchers.Main) {
            inbox.askDocumentSign(
                requestId = operationId.key,
                requester = requesterName(),
                documentNames = names,
                containedFiles = containedFiles,
                onApproved = { pin -> if (!answer.complete(pin)) pin.close() },
                onDenied = { answer.complete(null) },
                onShown = { if (firstPrompt) reportConsentShown(bridge, operationId) },
                wrongPin = wrongPin,
            )
        }
        return awaitHolder(answer, operationId)
    }

    private suspend fun <T> awaitHolder(
        answer: CompletableDeferred<T?>,
        operationId: RappOperationId,
    ): T? =
        try {
            answer.await()
        } finally {
            answer.cancel()
            withContext(NonCancellable + Dispatchers.Main) { inbox.dismiss(operationId.key) }
        }

    /**
     * Waits for the holder to present the card when none is ready, telling the
     * requester while it waits (section 8.2 item 4). Null when the card is
     * ready; otherwise why the wait ended without one.
     */
    private suspend fun awaitCard(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        action: RappAuthAction,
        forcePrompt: Boolean = false,
    ): RappCardFailure? {
        if (!forcePrompt && isCardReady()) return null
        val cancelled = CompletableDeferred<Unit>()
        var finishTap: (() -> Unit)? = null
        act(bridge) { it.reportProgress(operationId.toWire(), RappProgressEvent.WAITING_FOR_CARD) }
        val ready =
            try {
                val shown =
                    withContext(Dispatchers.Main) {
                        // A pending local tap and its credential belong to the local operation.
                        finishTap = beginRemoteTap() ?: return@withContext false
                        AppTrace.rappCardPromptShown(action.name)
                        inbox.showTapPrompt(
                            requestId = operationId.key,
                            requester = requesterName(),
                            action = action,
                            onCancel = {
                                finishTap?.invoke()
                                finishTap = null
                                cancelled.complete(Unit)
                            },
                        )
                        true
                    }
                if (!shown) return RappCardFailure.OPERATION_FAILED
                RappCardRetry.awaitReady(cancelled, awaitCardReady)
            } finally {
                AppTrace.rappCardPromptDismissed()
                withContext(NonCancellable + Dispatchers.Main) {
                    finishTap?.invoke()
                    inbox.dismissTapPrompt(operationId.key)
                }
                act(bridge) { it.reportProgress(operationId.toWire(), RappProgressEvent.CARD_WAIT_ENDED) }
            }
        return when {
            cancelled.isCompleted -> RappCardFailure.USER_CANCELLED
            ready && bridge === operationBridge -> null
            else -> RappCardFailure.CARD_ERROR
        }
    }

    // --- Reads (section 8.2 item 6) -------------------------------------------

    private fun beginSigningRead(): RappSigningRead? =
        synchronized(sessionLock) {
            selectedLeaf = null
            val offer = currentOffer() ?: return null
            val insertion = routes.current ?: return null
            RappSigningRead(insertion, offer)
        }

    private suspend fun read(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest,
    ) {
        val startedNs = System.nanoTime()
        val name = request.javaClass.simpleName
        AppTrace.rappOperationReceived(name)
        val completed =
            when (request) {
                // The card services expose neither the answer to reset nor its
                // historical bytes, so the inspection carries none (section 9.1).
                RappRequest.InspectCard -> {
                    act(bridge) { it.completeInspection(operationId.toWire(), byteArrayOf()) }
                }

                RappRequest.ReadIdentity -> {
                    val certificate = authenticationCertificate(bridge, operationId) ?: return
                    val identity = CertificateIdentity.fromDer(certificate.toWire())
                    if (identity == null) {
                        fail(bridge, operationId, RappCardFailure.OPERATION_FAILED)
                        return
                    }
                    act(bridge) {
                        it.completeIdentity(
                            operationId.toWire(),
                            identity.holderName,
                            identity.cardId,
                            identity.issuanceDate,
                            identity.expirationDate,
                            listOf(certificate.toWire()),
                        )
                    }
                }

                RappRequest.ReadAuthenticationCertificate -> {
                    val certificate = authenticationCertificate(bridge, operationId) ?: return
                    act(bridge) { it.completeCertificate(operationId.toWire(), certificate.toWire()) }
                }

                RappRequest.ReadSignatureCertificate -> {
                    val expected = beginSigningRead() ?: return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
                    val offer = expected.offer
                    val insertion = expected.insertion
                    val certificate =
                        when (val read = signatureCertificate(bridge, operationId, expected)) {
                            is CardRun.Answered -> read.result
                            is CardRun.Missing -> return fail(bridge, operationId, read.failure)
                        }
                    val live = currentCard(includeSigning = true)
                    val operation = currentCoroutineContext()
                    synchronized(sessionLock) {
                        if (!operation.isActive || runningOperation != operationId) return
                        if (act(bridge) { it.expireDue(RappClock.monotonicMs()) } !is RappBridgeOutcome.Idle) return
                        val sameSource =
                            currentOffer() === offer && routes.current === insertion && bridge === operationBridge
                        if (!sameSource || live != offer || !offer.admits(certificate)) {
                            cardChanged()
                            return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
                        }
                        val sent = act(bridge) { it.completeCertificate(operationId.toWire(), certificate.toWire()) }
                        if (sent is RappBridgeOutcome.Send && operation.isActive &&
                            bridge === operationBridge && currentOffer() === offer
                        ) {
                            selectedLeaf = RappSigningSelection(expected, certificate)
                        }
                    }
                }

                is RappRequest.ReadTravel,
                is RappRequest.BrowserAuthenticate,
                is RappRequest.WebEidAuthenticate,
                is RappRequest.SignDocument,
                is RappRequest.BatchSignDocuments,
                -> {
                    fail(bridge, operationId, RappCardFailure.OPERATION_FAILED)
                    return
                }
            }
        if (completed != null) AppTrace.rappOperationCompleted(name, elapsedMicros(startedNs))
    }

    /**
     * The authentication certificate of the card this phone offers, the one
     * `card.status` names; read from the card when only the card can tell.
     * Null when the operation already ended.
     */
    private suspend fun authenticationCertificate(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
    ): RappCertificate? {
        val certificate =
            (currentCard() as? RappOfferedCard.Present)?.certificate
                ?: run {
                    awaitCard(bridge, operationId, RappAuthAction.BROWSER_AUTH)?.let {
                        fail(bridge, operationId, it)
                        return null
                    }
                    readAuthCertWithTimeout()
                }
        if (certificate == null) {
            AppTrace.rappCardStepFailed("authentication-certificate-unreadable")
            fail(bridge, operationId, RappCardFailure.CARD_ERROR)
            return null
        }
        if (bridge !== operationBridge) return null
        storeReadAuthCertificate(certificate.toWire())
        return certificate
    }

    /** The signature certificate, read from the card, which a read of it needs present. */
    private suspend fun signatureCertificate(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        expected: RappSigningRead,
    ): CardRun<RappCertificate> {
        val read =
            when (val certificate = signingCertificate(bridge, operationId, expected)) {
                is CardRun.Answered -> certificate.result
                is CardRun.Missing -> return certificate
            }
        val der =
            try {
                read.copyDer()
            } finally {
                read.close()
            }
        return RappCertificate.fromDer(der)?.let { CardRun.Answered(it) }
            ?: CardRun.Missing(RappCardFailure.OPERATION_FAILED)
    }

    internal fun storeReadAuthCertificate(certDer: ByteArray) {
        // The current card belongs to this session. A USB read must neither
        // change a pairing record nor replace the identity bound to a saved CAN.
        lastReadAuthCertDer = certDer.copyOf()
    }

    private suspend fun readAuthCertWithTimeout(): RappCertificate? =
        authCardService()?.let { service -> RappCardRead.authenticationCertificate(service) }

    /** Only a transiently missing card may ask for another tap. */
    private suspend fun readSignatureCertificateWithTimeout(
        expected: RappSigningRead,
    ): CardRun<NativeQualifiedCertificate>? {
        val missing = CardRun.Missing(RappCardFailure.CARD_ERROR)
        if (currentOffer() !== expected.offer) return missing
        if (expected.offer.signing == RappSigningAvailability.ON_DEMAND) {
            val evidence =
                withTimeoutOrNull(RappCardRead.QUALIFIED_READ_TIMEOUT_MS) { readDeferredSigning(expected) }
                    ?: return missing
            if (evidence.interrupted) return null
            if (currentOffer() !== expected.offer) return missing
            val der = evidence.qualified
            if (der == null) {
                withdrawSigning(expected, evidence)
                return missing
            }
            primedQualifiedCertificate(der.copyOf())?.let { return CardRun.Answered(it) }
            withdrawSigning(expected, RappSigningEvidence.rejectedLeaf())
            return missing
        }
        val service = qualifiedCardService() ?: return null
        val result = RappCardRead.qualifiedCertificate(service) ?: return missing
        if (result is NativeCertificateReadResult.Failure) {
            return when (result.kind) {
                // REJECTED includes a missing file after qualified slot discovery.
                NativeCertificateReadFailure.REJECTED,
                NativeCertificateReadFailure.INVALID_CERTIFICATE,
                -> {
                    // This re-poll did not match a live authentication leaf. Retire
                    // the selection without recording a bad file against the registration.
                    withdrawSigning(expected, RappSigningEvidence.unavailable())
                    missing
                }

                NativeCertificateReadFailure.ACTIVATION_REQUIRED -> {
                    withdrawSigning(expected, RappSigningEvidence.unavailable())
                    missing
                }

                NativeCertificateReadFailure.CARD_UNAVAILABLE, NativeCertificateReadFailure.TRANSPORT_ERROR -> {
                    null
                }

                else -> {
                    missing
                }
            }
        }
        val certificate = (result as NativeCertificateReadResult.Success).certificate
        val der = certificate.copyDer()
        val usable =
            !der.contentEquals(expected.offer.certificate.toWire()) &&
                RappSigningEvidence.assess(der) == RappSigningAvailability.AVAILABLE
        if (usable && currentOffer() === expected.offer && expected.leaf?.toWire()?.contentEquals(der) == true) {
            return CardRun.Answered(certificate)
        }
        certificate.close()
        withdrawSigning(expected, RappSigningEvidence.unavailable())
        return missing
    }

    /** The card this phone holds now, named by its authentication certificate. */
    private suspend fun heldCard(): AuthenticationCardIdentity? =
        (currentCard() as? RappOfferedCard.Present)?.certificate?.toWire()?.let(AuthenticationCardIdentity::of)

    /** One checked-out submission per attempt. A lost answer never triggers a replay. */
    private suspend fun webEidAuthenticate(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest.WebEidAuthenticate,
    ) {
        val algorithm = request.signingAlgorithm() ?: return fail(bridge, operationId, RappCardFailure.UNSUPPORTED)
        awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH)
        val leaf = (currentCard() as? RappOfferedCard.Present)?.certificate
        if (leaf == null || RappCertificateFingerprint.of(leaf) != request.fingerprint) {
            return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
        }
        val card =
            AuthenticationCardIdentity.of(leaf.toWire()) ?: return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
        val command =
            lazy {
                approve(bridge, operationId) as? RappRequest.WebEidAuthenticate
                    ?: throw CancellationException("Operation ended")
            }
        var wrongPin: RappCardAnswer.WrongPin? = null
        var firstPrompt = true
        var held = heldPin1(card)
        while (true) {
            val checkout = held
            held = null
            val pin =
                checkout?.submission ?: askPin1(bridge, operationId, wrongPin, firstPrompt, request.origin)
                    ?: return fail(bridge, operationId, RappCardFailure.USER_CANCELLED)
            if (checkout == null) firstPrompt = false
            val answer =
                pin.use {
                    webEidAttempt(bridge, operationId, request, command, card, algorithm, pin, checkout?.generation)
                }
            when (answer) {
                RappCardAnswer.Done -> return
                is RappCardAnswer.Ends -> return fail(bridge, operationId, answer.failure)
                is RappCardAnswer.WrongPin -> wrongPin = answer
                RappCardAnswer.NotHeld -> wrongPin = null
            }
        }
    }

    private suspend fun webEidAttempt(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest.WebEidAuthenticate,
        command: Lazy<RappRequest.WebEidAuthenticate>,
        card: AuthenticationCardIdentity,
        algorithm: AuthenticationSigningAlgorithm,
        pin: Pin1Submission,
        heldGeneration: Long?,
    ): RappCardAnswer {
        if (pin.isHeld && !pin1Custody.holds(pin, card)) return RappCardAnswer.NotHeld
        val checked =
            when (val read = authenticationPreflight(bridge, operationId, pin, card)) {
                is CardRun.Answered -> read.result
                is CardRun.Missing -> return RappCardAnswer.Ends(read.failure)
            }
        if (checked.identity != card || authCardService() !== checked.service) {
            return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        }
        if (checked.attempts?.canRetry() != true) {
            pin1Custody.invalidate(checked.attempt.lease)
            return RappCardAnswer.Ends(RappCardFailure.RETRY_FLOOR)
        }
        if (!pin1Custody.admits(card, card.takeIf { pin.isHeld }, checked.retention, checked.attempt.lease)) {
            return RappCardAnswer.NotHeld
        }
        if (pin1Custody.refused(pin, card)) return RappCardAnswer.WrongPin.ALREADY_REJECTED
        val custody =
            custody(checked, heldGeneration) ?: return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        requireLive(bridge)
        if (!custody.commandAllowed()) return RappCardAnswer.Ends(RappCardFailure.USER_CANCELLED)
        if (!request.matches(command.value)) return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        val startedNs = System.nanoTime()
        val result =
            checked.service.signWebEid(
                algorithm = algorithm,
                pin1 = pin.copy(),
                boundDigest = command.value.fingerprint.bind(command.value.digest),
                isLive = custody.commandAllowed,
            )
        return when (result) {
            is AuthenticationSignResult.Success -> {
                authenticated(bridge, operationId, startedNs, custody, pin, checked.service, result)
            }

            is AuthenticationSignResult.Failure -> {
                authenticationAnswer(result.kind, result.remainingRetries, pin, card, custody.lease)
            }
        }
    }

    private suspend fun authenticate(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        request: RappRequest.BrowserAuthenticate,
    ) {
        val algorithm = authenticationSigningAlgorithmFor(request.algorithm)
        if (algorithm == null) {
            fail(bridge, operationId, RappCardFailure.UNSUPPORTED)
            return
        }
        awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH)
        val card = heldCard()
        awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH)
        val held = card?.let(::heldPin1)
        var heldFor = card.takeIf { held != null }
        var heldGeneration = held?.generation
        val first = held?.submission ?: askPin1(bridge, operationId, wrongPin = null, firstPrompt = true)
        if (first == null) {
            fail(bridge, operationId, RappCardFailure.USER_CANCELLED)
            return
        }
        HeldPin(first).use { pin ->
            val command =
                lazy {
                    approve(bridge, operationId) as? RappRequest.BrowserAuthenticate
                        ?: throw CancellationException("Authentication ended")
                }
            while (true) {
                val answer =
                    signAuthentication(
                        bridge,
                        operationId,
                        algorithm,
                        command,
                        pin.submission,
                        card,
                        heldGeneration,
                    )
                when (answer) {
                    RappCardAnswer.Done -> {
                        return
                    }

                    is RappCardAnswer.Ends -> {
                        fail(bridge, operationId, answer.failure)
                        return
                    }

                    is RappCardAnswer.WrongPin, RappCardAnswer.NotHeld -> {
                        // Drop the previous attempt before the next prompt can wait.
                        pin.submission.close()
                        val next =
                            askPin1(
                                bridge,
                                operationId,
                                answer as? RappCardAnswer.WrongPin,
                                firstPrompt = heldFor != null,
                            )
                        if (next == null) {
                            fail(bridge, operationId, RappCardFailure.USER_CANCELLED)
                            return
                        }
                        pin.replace(next)
                        heldFor = null
                        heldGeneration = null
                    }
                }
            }
        }
    }

    private class HeldPinWithGeneration(
        val submission: Pin1Submission,
        val generation: Long?,
    )

    private fun requireLive(bridge: RappOperationBridge) {
        if (act(bridge) { it.expireDue(RappClock.monotonicMs()) } != RappBridgeOutcome.Idle) {
            throw CancellationException("Operation ended")
        }
    }

    /** The engine enforces the requester's deadline until the first credential command. */
    private suspend fun awaitUnlock(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        action: RappAuthAction,
    ): Boolean {
        requireLive(bridge)
        val started = RappClock.monotonicMs()
        val waited =
            withTimeoutOrNull(MAXIMUM_OPERATION_LIFETIME_MS.toLong()) {
                waitForKeyguard(bridge, operationId, action)
            }
        if (waited == false) return false
        // A lock ends foreground travel consent even if unlock and resume were immediate.
        inbox.travelCan.clear()
        requireLive(bridge)
        // Bound a relock between commands even after the engine released the first one.
        check(waited != null && RappClock.monotonicMs() - started < MAXIMUM_OPERATION_LIFETIME_MS)
        return true
    }

    private suspend fun waitForKeyguard(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        action: RappAuthAction,
    ): Boolean =
        RappUnlockGate.awaitUnlocked(
            keyguard,
            action,
            progress = { event ->
                requireLive(bridge)
                if (act(bridge) { it.reportProgress(operationId.toWire(), event) } !is RappBridgeOutcome.Send) {
                    act(bridge) { it.operationFailed(operationId.toWire()) }
                    throw CancellationException("Request no longer pending")
                }
            },
            tell = { pending ->
                AppTrace.rappUnlockWaitStarted()
                withContext(Dispatchers.Main) { inbox.showUnlockWait(operationId.key, requesterName(), pending) }
            },
            withdraw = {
                AppTrace.rappUnlockWaitEnded()
                withContext(NonCancellable + Dispatchers.Main) { inbox.dismiss(operationId.key) }
            },
        )

    /** Reconnection to the same pairing preserves approval only during this insertion. */
    private fun requester(): RappPin1Requester? {
        val pairing = routed?.pairing?.id ?: return null
        val insertion = routes.current ?: return null
        if (insertion.route != cardRoute()) return null
        return RappPin1Requester(pairing, insertion)
    }

    private fun liveRequester(): RappPin1Requester? =
        requester()?.takeIf { isCardReady() && authCardService()?.hasLiveCard == true }

    private fun heldPin1(card: AuthenticationCardIdentity): HeldPinWithGeneration? {
        val generation = pin1Custody.generation
        val verified = pin1Custody.held(card) ?: return null
        if (pin1Custody.generation != generation) {
            verified.close()
            return null
        }
        return HeldPinWithGeneration(verified, generation)
    }

    /**
     * Whether a held PIN 1 copied before a card wait is still authorised to
     * sign after unlocking: the card must still match
     * [heldFor], and custody must not have been cleared or replaced since
     * [heldGeneration] (`security-review#84` A19).
     */
    private fun heldPinStillValid(
        pin: Pin1Submission,
        card: AuthenticationCardIdentity,
        heldFor: AuthenticationCardIdentity?,
        heldGeneration: Long?,
    ): Boolean {
        if (heldFor == null) return true
        return heldFor == card &&
            heldGeneration != null &&
            pin1Custody.generation == heldGeneration &&
            pin1Custody.holds(pin, card)
    }

    private class AuthenticationPreflight(
        val service: AuthenticationCardService,
        val attempt: RappPin1Attempt,
        observed: RappPin1Attempt.Observation,
    ) {
        val identity = observed.identity
        val attempts = observed.attempts
        val retention = observed.retention
    }

    /** Bind the service, reader insertion, pairing and lease before reading either the identity or the counter. */
    private suspend fun authenticationPreflight(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        pin: Pin1Submission,
        expected: AuthenticationCardIdentity?,
    ): CardRun<AuthenticationPreflight> {
        if (!pin.isHeld) {
            awaitCard(bridge, operationId, RappAuthAction.BROWSER_AUTH)?.let { return CardRun.Missing(it) }
            if (authCardService() == null) {
                awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH)
                awaitCard(bridge, operationId, RappAuthAction.BROWSER_AUTH, forcePrompt = true)?.let {
                    return CardRun.Missing(it)
                }
            }
        }
        val missing = CardRun.Missing(RappCardFailure.CARD_ERROR)
        val service = authCardService() ?: return missing
        val source = requester() ?: return missing
        val present = service.capturePresence()
        val context = currentCoroutineContext()
        val attempt =
            RappPin1Attempt(pin1Custody, source) {
                context.isActive && operationBridge === bridge && closing == null &&
                    requester() == source && authCardService() === service && present() &&
                    pin.isLive() && (!pin.isHeld || service.hasLiveCard)
            }
        val observed =
            attempt.read(
                expected = expected,
                held = pin.isHeld,
                identity = { AuthenticationCardReads.identity(service) },
                preflight = { AuthenticationCardReads.pin1Preflight(service) },
                fallback = { AuthenticationCardReads.pin1Counter(service)?.retries },
                unlock = { awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH) },
            ) ?: return missing
        return CardRun.Answered(AuthenticationPreflight(service, attempt, observed))
    }

    /** A fresh entry must be verified even when a previous requester left the card authenticated. */
    private suspend fun signAuthentication(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        algorithm: AuthenticationSigningAlgorithm,
        approval: Lazy<RappRequest.BrowserAuthenticate>,
        pin: Pin1Submission,
        expected: AuthenticationCardIdentity?,
        heldGeneration: Long?,
    ): RappCardAnswer {
        awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH)
        if (pin.isHeld && !pin.isLive()) return RappCardAnswer.NotHeld
        val startedNs = System.nanoTime()
        val preflight =
            when (val read = authenticationPreflight(bridge, operationId, pin, expected)) {
                is CardRun.Answered -> read.result
                is CardRun.Missing -> return RappCardAnswer.Ends(read.failure)
            }
        val service = preflight.service
        val card = preflight.identity
        val heldFor = expected.takeIf { pin.isHeld }
        if (pin1Custody.refused(pin, card)) return RappCardAnswer.WrongPin.ALREADY_REJECTED
        if (!heldPinStillValid(pin, card, heldFor, heldGeneration) ||
            !pin1Custody.admits(card, heldFor, preflight.retention, preflight.attempt.lease)
        ) {
            return RappCardAnswer.NotHeld
        }
        val custody =
            custody(preflight, heldGeneration)
                ?: return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        if (!custody.commandAllowed()) return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        val digest = approval.value.digest
        if (digest.isEmpty() || !custody.commandAllowed()) return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        if (!pin.isHeld) {
            val verification = service.verifyAuthenticationPin(pin.copy(custody.commandAllowed))
            verification.result.authenticationFailure()?.let { failure ->
                return authenticationAnswer(failure, verification.remainingRetries, pin, card, custody.lease)
            }
        }
        val ready =
            custody.attempt.readyToSign(
                deadline = operationDeadline,
                now = RappClock::monotonicMs,
                locked = { keyguard.isLocked },
                unlock = { awaitUnlock(bridge, operationId, RappAuthAction.BROWSER_AUTH) },
                recheck = { recheckAuthentication(preflight) },
            )
        if (!ready || !custody.commandAllowed()) {
            pin1Custody.invalidate(custody.lease)
            return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
        }
        val result = service.signAuthenticationDigest(algorithm, pin.copy(custody.commandAllowed), digest)
        return when (result) {
            is AuthenticationSignResult.Success -> {
                authenticated(bridge, operationId, startedNs, custody, pin, service, result)
            }

            is AuthenticationSignResult.Failure -> {
                authenticationAnswer(result.kind, result.remainingRetries, pin, card, custody.lease)
            }
        }
    }

    /** A post-VERIFY unlock may re-read the same card and counter, never replay a credential command. */
    private suspend fun recheckAuthentication(checked: AuthenticationPreflight): Boolean {
        val service = checked.service
        if (AuthenticationCardReads.identity(service) != checked.identity || !checked.attempt.live()) return false
        val state = AuthenticationCardReads.pin1Preflight(service)
        if (state != null) return Pin1Retention.fromPreflight(checked.identity, state) != null
        // Some one-shot channels only provide the counter, never authorization for reuse.
        if (checked.retention != null || !checked.attempt.live()) return false
        val attempts = AuthenticationCardReads.pin1Counter(service)?.retries ?: return false
        return attempts.canRetry()
    }

    /**
     * What a refused authentication command means; a wrong PIN is remembered
     * for [card] so it is never sent again to it.
     */
    private fun authenticationAnswer(
        failure: AuthenticationSignFailure,
        remainingRetries: PinRetries?,
        pin: Pin1Submission,
        card: AuthenticationCardIdentity,
        lease: Pin1Lease?,
    ): RappCardAnswer {
        if (failure == AuthenticationSignFailure.WRONG_PIN) {
            pin1Custody.refuse(pin, card, lease)
        }
        pin1Custody.invalidate(lease)
        return RappCardAnswer.of(failure, remainingRetries)
    }

    private class Custody(
        val retention: Pin1Retention?,
        val attempt: RappPin1Attempt,
        val commandAllowed: () -> Boolean,
    ) {
        val lease = attempt.lease
    }

    private fun custody(
        checked: AuthenticationPreflight,
        heldGeneration: Long?,
    ): Custody? {
        val attempt = checked.attempt
        if (heldGeneration != null && heldGeneration != attempt.lease?.generation) return null
        return Custody(checked.retention?.forRequester(attempt.source, attempt.lease), attempt) {
            attempt.commandAllowed(keyguard.isLocked)
        }
    }

    /**
     * Holds the accepted PIN 1 in memory when [custody] gives leave, and
     * completes the operation with the signature; without leave the PIN
     * served this operation only.
     */
    private fun authenticated(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        startedNs: Long,
        custody: Custody,
        pin: Pin1Submission,
        service: AuthenticationCardService,
        result: AuthenticationSignResult.Success,
    ): RappCardAnswer {
        try {
            val rawSignature = result.signature.copyBytes()
            val curve = RappEcdsaWireSignature.curve(result.signature.algorithm.keyProfile)
            val wireSignature =
                if (curve != null) {
                    try {
                        RappEcdsaWireSignature.toRaw(rawSignature, curve)
                    } finally {
                        rawSignature.fill(0)
                    } ?: run {
                        pin1Custody.invalidate(custody.lease)
                        return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
                    }
                } else {
                    rawSignature
                }
            synchronized(sessionLock) {
                if (!custody.attempt.mayComplete(pin.isHeld, result.nfcPresence)) {
                    pin1Custody.invalidate(custody.lease)
                    return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
                }
                val sent = act(bridge) { it.completeSignature(operationId.toWire(), wireSignature) }
                if (!custody.attempt.queued(sent)) return RappCardAnswer.Ends(RappCardFailure.CARD_ERROR)
                retainAfterAuthentication(custody, pin, service, result)
            }
            ensureAuthCertCached(service)
            AppTrace.rappOperationCompleted("browser_auth", elapsedMicros(startedNs))
            return RappCardAnswer.Done
        } finally {
            result.signature.close()
        }
    }

    private fun retainAfterAuthentication(
        custody: Custody,
        pin: Pin1Submission,
        service: AuthenticationCardService,
        result: AuthenticationSignResult.Success,
    ) {
        val retention = custody.retention ?: return
        val generation = custody.lease?.generation ?: return
        if (!custody.commandAllowed() || !service.hasLiveCard || !custody.attempt.continuous(result.nfcPresence)) return
        val stored =
            onAuthenticationVerified?.invoke(pin.copyBytes(), retention, generation)
                ?: pin1Custody.hold(pin, retention, generation)
        if (!stored) pin1Custody.invalidate(custody.lease)
    }

    private fun ensureAuthCertCached(service: AuthenticationCardService) {
        if (lastReadAuthCertDer != null) return
        val bridge = operationBridge ?: return
        service.requestAuthenticationCertificate { cert ->
            try {
                cert?.copyDer()?.let { der ->
                    if (bridge === operationBridge) storeReadAuthCertificate(der)
                }
            } catch (_: Exception) {
            } finally {
                cert?.close()
            }
        }
    }

    // --- Document signing (section 9.3) --------------------------------------

    /**
     * Signs [documents] in order with the one PIN 2 entry the holder
     * approved, then answers with [complete] over the signatures. The
     * prompt lists [containedFiles] under a package's name (section 9.3). A wrong PIN
     * asks the holder again; signing that stops delivers no signature.
     */
    private suspend fun signDocuments(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        keyProfile: RappCardKeyProfile,
        algorithm: RappSignatureAlgorithm,
        documents: List<RappDocument>,
        containedFiles: List<String>,
        complete: List<ByteArray>.(RappOperationBridge) -> RappBridgeAction,
    ) {
        val names = documents.map { it.name }
        val qualified = qualifiedSigningAlgorithmFor(keyProfile, algorithm)
        if (qualified == null) {
            fail(bridge, operationId, RappCardFailure.UNSUPPORTED)
            return
        }
        val expected = selectedLeaf ?: return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
        val first = askPin2(bridge, operationId, names, containedFiles, wrongPin = null, firstPrompt = true)
        if (first == null) {
            fail(bridge, operationId, RappCardFailure.USER_CANCELLED)
            return
        }
        HeldPin(first).use { pin ->
            val command = lazy { approve(bridge, operationId) ?: throw CancellationException("Signing ended") }
            val startedNs = System.nanoTime()
            awaitUnlock(bridge, operationId, RappAuthAction.DOCUMENT_SIGN)
            val certificate =
                when (val read = signingCertificate(bridge, operationId, expected, forSigning = true)) {
                    is CardRun.Answered -> read.result
                    is CardRun.Missing -> return fail(bridge, operationId, read.failure)
                }
            if (!matchesSelectedLeaf(expected, certificate)) {
                certificate.close()
                return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
            }
            val signatures = mutableListOf<ByteArray>()
            val outcome =
                try {
                    RappBatchSignatureRun(
                        digests = documents.map { it.digest },
                        sign = { digest ->
                            signDocument(
                                bridge,
                                operationId,
                                names,
                                containedFiles,
                                qualified,
                                certificate,
                                digest,
                                pin,
                                command,
                            )
                        },
                        record = { signature ->
                            synchronized(sessionLock) {
                                if (operationBridge !== bridge || !isSelected(expected)) {
                                    fail(bridge, operationId, RappCardFailure.CARD_ERROR)
                                    throw CancellationException("Selected card changed")
                                }
                                if (command.value is RappRequest.BatchSignDocuments) {
                                    bridge.recordBatchSignature(operationId.toWire(), signature)
                                }
                                signatures += signature
                            }
                        },
                    ).run()
                } finally {
                    certificate.close()
                }
            when (outcome) {
                RappBatchSignatureRun.Outcome.Completed -> {
                    synchronized(sessionLock) {
                        if (operationBridge !== bridge || !isSelected(expected)) {
                            return fail(bridge, operationId, RappCardFailure.CARD_ERROR)
                        }
                        act(bridge) { signatures.complete(it) }
                    }
                    AppTrace.rappOperationCompleted("document_sign", elapsedMicros(startedNs))
                }

                is RappBatchSignatureRun.Outcome.Stopped -> {
                    RappSigningEvidence.restriction(outcome.failure)?.let { withdrawSigning(expected, it) }
                    fail(bridge, operationId, outcome.failure)
                }
            }
        }
    }

    private fun isSelected(expected: RappSigningSelection): Boolean =
        expected === selectedLeaf &&
            expected.insertion === routes.current &&
            expected.insertion.route == cardRoute() &&
            expected.offer.admits(expected.leaf)

    private fun matchesSelectedLeaf(
        expected: RappSigningSelection,
        certificate: NativeQualifiedCertificate,
    ): Boolean = isSelected(expected) && expected.leaf.toWire().contentEquals(certificate.copyDer())

    private fun withdrawSigning(
        expected: RappSigningRead,
        limited: RappSigningEvidence,
    ) {
        synchronized(sessionLock) {
            if (expected.offer !== currentOffer() || expected.insertion !== routes.current) return
            selectedLeaf = null
            restriction = limited
            val route = expected.insertion.route
            if (route is RappCardRoute.Nfc) {
                primedCanStore?.let { store ->
                    synchronized(store) {
                        val auth = store.readAuthCertificateDer()
                        if (route.registration == store.registrationGeneration && auth != null &&
                            expected.offer.certificate
                                .toWire()
                                .contentEquals(auth)
                        ) {
                            store.writeAuthCertificateDer(auth, limited)
                        }
                    }
                }
            }
            val bridge = operationBridge ?: return
            val card = RappOfferedCard.Present(expected.offer.certificate, limited.availability)
            publish(bridge, expected.insertion, RappCardReport(card, cardReader()))
        }
    }

    private suspend fun signingCertificate(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        expected: RappSigningRead,
        forSigning: Boolean = false,
    ): CardRun<NativeQualifiedCertificate> {
        suspend fun waitForCard(): RappCardFailure? {
            if (forSigning) awaitUnlock(bridge, operationId, RappAuthAction.DOCUMENT_SIGN)
            return awaitCard(bridge, operationId, RappAuthAction.DOCUMENT_SIGN, forcePrompt = true)
        }

        awaitCard(bridge, operationId, RappAuthAction.DOCUMENT_SIGN)?.let { return CardRun.Missing(it) }
        if (qualifiedCardService() == null) {
            waitForCard()?.let {
                return CardRun.Missing(it)
            }
        }
        val first = readSignatureCertificateWithTimeout(expected)
        if (first != null) return first
        waitForCard()?.let { return CardRun.Missing(it) }
        return readSignatureCertificateWithTimeout(expected) ?: CardRun.Missing(RappCardFailure.CARD_ERROR)
    }

    private suspend fun signDocument(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        names: List<String>,
        containedFiles: List<String>,
        algorithm: QualifiedSigningAlgorithm,
        certificate: NativeQualifiedCertificate,
        digest: ByteArray,
        pin: HeldPin<Pin2Submission>,
        approval: Lazy<RappRequest>,
    ): RappBatchSignatureRun.Step {
        while (true) {
            var waitFailure = RappCardFailure.CARD_ERROR
            val result =
                when (
                    val run =
                        qualifiedSignature(
                            bridge,
                            operationId,
                            algorithm,
                            certificate,
                            digest,
                            pin.submission,
                            approval,
                        ) {
                            waitFailure = it
                        }
                ) {
                    is RappCardRetry.Run.Answered -> {
                        run.result
                    }

                    is RappCardRetry.Run.Counted -> {
                        QualifiedSignResult.Failure(QualifiedSignFailure.WRONG_PIN, run.attemptsLeft)
                    }

                    RappCardRetry.Run.RetryFloor -> {
                        return RappBatchSignatureRun.Step.Failed(RappCardFailure.RETRY_FLOOR)
                    }

                    RappCardRetry.Run.CardMissing -> {
                        return RappBatchSignatureRun.Step.Failed(waitFailure)
                    }

                    RappCardRetry.Run.Unproven -> {
                        return RappBatchSignatureRun.Step.Failed(RappCardFailure.CARD_ERROR)
                    }
                }
            val failure =
                when (result) {
                    is QualifiedSignResult.Success -> {
                        return try {
                            wireSignature(result)?.let { RappBatchSignatureRun.Step.Signed(it) }
                                ?: RappBatchSignatureRun.Step.Failed(RappCardFailure.CARD_ERROR)
                        } finally {
                            result.signature.close()
                        }
                    }

                    is QualifiedSignResult.Failure -> {
                        result
                    }
                }
            when (val answer = RappCardAnswer.of(failure.kind, failure.remainingRetries)) {
                is RappCardAnswer.WrongPin -> {
                    val next =
                        askPin2(bridge, operationId, names, containedFiles, answer, firstPrompt = false)
                            ?: return RappBatchSignatureRun.Step.Failed(RappCardFailure.USER_CANCELLED)
                    pin.replace(next)
                }

                is RappCardAnswer.Ends -> {
                    return RappBatchSignatureRun.Step.Failed(answer.failure)
                }

                RappCardAnswer.Done, RappCardAnswer.NotHeld -> {
                    return RappBatchSignatureRun.Step.Failed(RappCardFailure.OPERATION_FAILED)
                }
            }
        }
    }

    /**
     * One qualified signature over [digest]. A card that left the field
     * before answering is waited for, and the command repeated only when the
     * card back holds [certificate], so the PIN 2 typed for it reaches no
     * other card, and the PIN 2 attempts show the card did not count the PIN
     * (section 10.2); [waitFailure] receives why a wait ended without a card.
     */
    private suspend fun qualifiedSignature(
        bridge: RappOperationBridge,
        operationId: RappOperationId,
        algorithm: QualifiedSigningAlgorithm,
        certificate: NativeQualifiedCertificate,
        digest: ByteArray,
        pin: Pin2Submission,
        approval: Lazy<RappRequest>,
        waitFailure: (RappCardFailure) -> Unit,
    ): RappCardRetry.Run<QualifiedSignResult> {
        var fresh: NativeQualifiedCertificate? = null
        val attemptsLeft: suspend () -> PinRetries? = {
            qualifiedCardService()?.let { service -> RappCardRead.pin2AttemptsLeft(service) }
        }
        return try {
            val before = attemptsLeft()
            RappCardRetry.run(
                before = before,
                attemptsLeft = attemptsLeft,
                command = {
                    if (keyguard.isLocked) return@run null
                    val expected = selectedLeaf
                    if (expected == null || !matchesSelectedLeaf(expected, fresh ?: certificate)) {
                        return@run QualifiedSignResult.Failure(QualifiedSignFailure.CERTIFICATE_MISMATCH)
                    }
                    val request = approval.value
                    check(request is RappRequest.SignDocument || request is RappRequest.BatchSignDocuments)
                    check(!keyguard.isLocked)
                    requestQualifiedSignature(bridge, expected, algorithm, fresh ?: certificate, digest, pin)
                        ?: QualifiedSignResult.Failure(QualifiedSignFailure.CARD_UNAVAILABLE)
                },
                cardLeft = { it is QualifiedSignResult.Failure && it.kind == QualifiedSignFailure.CARD_UNAVAILABLE },
                awaitUnlock = { awaitUnlock(bridge, operationId, RappAuthAction.DOCUMENT_SIGN) },
            ) { forcePrompt ->
                val failure = awaitCard(bridge, operationId, RappAuthAction.DOCUMENT_SIGN, forcePrompt)
                if (failure != null) waitFailure(failure)
                fresh?.close()
                fresh = null
                val selection = selectedLeaf
                if (failure == null && selection != null) {
                    val read = readSignatureCertificateWithTimeout(selection)
                    fresh = (read as? CardRun.Answered)?.result
                }
                fresh?.copyDer()?.contentEquals(certificate.copyDer()) == true
            }
        } finally {
            fresh?.close()
        }
    }

    private suspend fun requestQualifiedSignature(
        bridge: RappOperationBridge,
        expected: RappSigningSelection,
        algorithm: QualifiedSigningAlgorithm,
        certificate: NativeQualifiedCertificate,
        digest: ByteArray,
        pin: Pin2Submission,
    ): QualifiedSignResult? {
        val service = qualifiedCardService() ?: return null
        val operation = currentCoroutineContext()
        if (operation[Job] == null) return null
        val notifyPin2ChangeRequired = capturePin2ChangeRequired?.invoke(service)
        val deferred = CompletableDeferred<QualifiedSignResult>()
        service.requestQualifiedDigestSignature(
            algorithm = algorithm,
            pin2 = Pin2Submission.fromOwnedBytes(pin.copyBytes()),
            digest = digest,
            expectedCertificate = certificate,
            stillAllowed = {
                operation.isActive && operationBridge === bridge && closing == null &&
                    !keyguard.isLocked && qualifiedCardService() === service && isSelected(expected)
            },
        ) { result -> deferred.complete(result) }
        val result = deferred.await()
        if (result is QualifiedSignResult.Failure) {
            if (result.kind == QualifiedSignFailure.CERTIFICATE_MISMATCH) {
                // The native signer compares the live leaf once more immediately before VERIFY.
                synchronized(sessionLock) {
                    if (selectedLeaf === expected) selectedLeaf = null
                }
            } else if (result.kind == QualifiedSignFailure.PIN2_CHANGE_REQUIRED) {
                notifyPin2ChangeRequired?.let { notify ->
                    scope.launch(Dispatchers.Main) { notify() }
                }
            }
        }
        return result
    }

    /** The section 9.2 wire form of a qualified signature: raw `r || s` for ECDSA. */
    private fun wireSignature(result: QualifiedSignResult.Success): ByteArray? {
        val rawSig = result.signature.copyBytes()
        val curve = RappEcdsaWireSignature.curve(result.signature.algorithm.keyProfile)
        return if (curve != null) {
            try {
                RappEcdsaWireSignature.toRaw(rawSig, curve)
            } finally {
                rawSig.fill(0)
            }
        } else {
            rawSig
        }
    }

    override fun close() {
        synchronized(sessionLock) {
            isClosed = true
            pin1Custody.revokeRemote()
            RappCustodianService.stop(context)
            withdrawalJob?.cancel()
            withdrawalJob = null
            hintRefreshJob?.cancel()
            hintRefreshJob = null
            dropConnection()
            stopBluetooth()
            activeListener?.close()
            activeListener = null
            sessionRouting?.close()
            sessionRouting = null
        }
        cardStatusLane.close()
    }
}

/** RAPP section 9.4 discloses the verified DG7 inventory only with the full text selection. */
internal fun TravelResult.toRappDocument(fields: TravelFields): RappTravelDocument =
    RappTravelDocument(
        portrait,
        signature,
        surname,
        givenNames,
        dateOfBirth,
        sex,
        personalNumber,
        nationality,
        issuingCountry,
        documentType,
        documentNumber,
        dateOfExpiry,
        signatureAvailable = if (fields == TravelFields.text) !signatureAbsent else null,
    )
