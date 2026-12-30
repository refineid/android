// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.ESTONIAN_PIN_TRY_LIMIT
import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.NativeCardSessionMaterial
import fi.refineid.android.core.NativePin1Preflight
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.PIN1_MINIMUM_LENGTH
import fi.refineid.android.core.Pin1Counter
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.attemptsLeft
import fi.refineid.android.core.counter
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderCardPresenceWatch
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/**
 * The custodian's PIN 1 across browser authentications, step by step as
 * the proxy dispatcher takes it: asked once, then spent with no prompt
 * until the card leaves or refuses it (RAPP v26.12.29 section 11 item 2).
 */
class RappPin1CustodyTest {
    @Test
    fun theFirstAuthenticationAsksAndTheSecondAsksNothing() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }

        assertNull("nothing is held before the first authentication", custody.held(CARD_A))
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        // The card stays in the reader, so its status reads verified.
        repeat(LATER_AUTHENTICATIONS) {
            val held = checkNotNull(custody.held(CARD_A)) { "a held PIN is spent with no prompt" }
            held.use { pin ->
                val retention =
                    Pin1Retention.of(CARD_A, NativePin1State.Verified.counter(NativePinReferenceScheme.CITIZEN))
                assertTrue(custody.admits(CARD_A, heldFor = CARD_A, retention = retention))
                assertTrue("a held PIN needs no separate VERIFY", custody.holds(pin, CARD_A))
                assertTrue(custody.hold(pin, checkNotNull(retention), custody.generation))
            }
        }
        assertNull(cache.take(CARD_A))
    }

    @Test
    fun aPinTheCardRefusedEndsTheHold() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        syntheticPin().use(custody::refuse)

        assertNull(custody.held(CARD_A))
        syntheticPin().use { assertTrue(custody.refused(it)) }
    }

    @Test
    fun theCardLeavingTheReaderEndsTheHold() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        val watch = ReaderCardPresenceWatch()
        watch.presenceEnded(UsbReaderSnapshot(ReaderConnectionStatus.READY, CardPresence.PRESENT))
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        // The application clears the cache when the watch reports the end.
        if (watch.presenceEnded(UsbReaderSnapshot(ReaderConnectionStatus.READY, CardPresence.NOT_PRESENT))) {
            cache.clear()
        }

        assertNull(custody.held(CARD_A))
    }

    @Test
    fun anotherCardGetsNothingAndEndsTheHold() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        assertNull(custody.held(CARD_B))
        assertNull(custody.held(CARD_A))
    }

    @Test
    fun aHeldPinGoesNowhereOnceItsCardCounterFalls() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        val fallen =
            Pin1Retention.of(
                CARD_A,
                NativePin1State.Remaining(PinRetries(ONE_ATTEMPT_SPENT)).counter(NativePinReferenceScheme.CITIZEN),
            )
        assertFalse(custody.admits(CARD_A, heldFor = CARD_A, retention = fallen))
        assertNull(custody.held(CARD_A))
    }

    @Test
    fun aPinEnteredBelowTheTryLimitServesOnlyItsOperation() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        val retention =
            Pin1Retention.of(
                CARD_A,
                NativePin1State.Remaining(PinRetries(ONE_ATTEMPT_SPENT)).counter(NativePinReferenceScheme.CITIZEN),
            )

        assertTrue(
            "an entered PIN still goes to its card",
            custody.admits(CARD_A, heldFor = null, retention = retention),
        )
        assertNull(retention)
        assertNull(custody.held(CARD_A))
    }

    /**
     * Two authentications on one held secure channel, as the NFC session
     * and a PACE card in the USB reader run them: the count the second one
     * reads before using the held PIN is the try limit the accepted VERIFY
     * set, so the PIN stays held and needs no prompt.
     */
    @Test
    fun aPinAcceptedOnAHeldChannelIsSpentWithNoPromptNextTime() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        val channel = NativeCardSessionMaterial()
        channel.cachePin1Preflight(openedAt(FINEID_PIN_TRY_LIMIT))

        syntheticPin().use { entered ->
            val retention = Pin1Retention.of(CARD_A, attemptsLeft(channel))
            assertTrue(custody.admits(CARD_A, heldFor = null, retention = retention))
            // VERIFY, then the signature, each accepted by the card.
            repeat(PIN_COMMANDS_PER_AUTHENTICATION) {
                channel.pin1CountUnknown()
                channel.pin1Accepted()
            }
            assertTrue(custody.hold(entered, checkNotNull(retention), custody.generation))
        }

        repeat(LATER_AUTHENTICATIONS) {
            val held = checkNotNull(custody.held(CARD_A)) { "a held PIN is spent with no prompt" }
            held.use { pin ->
                val retention = Pin1Retention.of(CARD_A, attemptsLeft(channel))
                assertTrue(custody.admits(CARD_A, heldFor = CARD_A, retention = retention))
                assertTrue(custody.holds(pin, CARD_A))
                channel.pin1CountUnknown()
                channel.pin1Accepted()
                assertTrue(custody.hold(pin, checkNotNull(retention), custody.generation))
            }
        }
        assertNull(cache.take(CARD_A))
    }

    /**
     * A PIN command on the held channel whose effect is not known leaves the
     * count unread; the next authentication then ends the hold and asks.
     */
    @Test
    fun aCountLeftUnknownOnAHeldChannelEndsTheHold() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        val channel = NativeCardSessionMaterial()
        channel.cachePin1Preflight(openedAt(FINEID_PIN_TRY_LIMIT))
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        channel.pin1CountUnknown()

        assertNull(attemptsLeft(channel))
        val retention = Pin1Retention.of(CARD_A, attemptsLeft(channel))
        assertFalse(custody.admits(CARD_A, heldFor = CARD_A, retention = retention))
        assertNull(custody.held(CARD_A))
    }

    @Test
    fun aPinRefusedOnAHeldChannelIsNotHeld() {
        val cache = AuthenticationPinCache()
        val custody = RappPin1Custody(cache) { REQUESTER }
        val channel = NativeCardSessionMaterial()
        channel.cachePin1Preflight(openedAt(FINEID_PIN_TRY_LIMIT))
        acceptEntered(custody, syntheticPin(), NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)))

        channel.pin1CountUnknown()
        syntheticPin().use(custody::refuse)

        assertNull(attemptsLeft(channel))
        assertNull(custody.held(CARD_A))
        syntheticPin().use { assertTrue(custody.refused(it)) }
    }

    @Test
    fun aPairCanReconnectButAnotherComputerAndTheLocalBrowserCannotBorrowItsPin() {
        val cache = AuthenticationPinCache()
        var requester: RappPin1Requester? = REQUESTER
        val custody = RappPin1Custody(cache) { requester }
        acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
        assertFalse(cache.hasPin)
        assertFalse(cache.holds(CARD_A))
        assertNull(cache.take(CARD_A))
        syntheticPin().use { assertFalse(cache.isVerified(it, CARD_A)) }

        requester = REQUESTER.copy(pairing = OTHER_PAIR)
        assertNull(custody.held(CARD_A))
        requester = null
        assertNull(custody.held(CARD_A))
        requester = REQUESTER.copy(pairing = checkNotNull(RappPairId.fromWire(PAIR.toWire())))
        checkNotNull(custody.held(CARD_A)).use {
            assertTrue(it.isHeld)
            assertTrue(custody.holds(it, CARD_A))
            assertNull("an in-flight checkout cannot be reused", custody.held(CARD_A))
        }
        assertNull("a failed checkout is never restored", custody.held(CARD_A))
    }

    @Test
    fun aLocalApprovalCannotStartSilentRemoteAuthentication() {
        val cache = AuthenticationPinCache()
        val retention =
            checkNotNull(
                Pin1Retention.of(
                    CARD_A,
                    Pin1Counter(NativePinReferenceScheme.CITIZEN, PinRetries(FINEID_PIN_TRY_LIMIT)),
                ),
            )
        syntheticPin().use { assertTrue(cache.recordVerified(it.copyBytes(), retention)) }
        val custody = RappPin1Custody(cache) { REQUESTER }
        assertNull(custody.held(CARD_A))
        checkNotNull(cache.take(CARD_A)).use { assertFalse(custody.holds(it, CARD_A)) }
    }

    @Test
    fun anOldCheckoutCannotSurviveFieldLossReaderChangeOrRevocation() {
        val retention =
            checkNotNull(
                Pin1Retention.of(
                    CARD_A,
                    Pin1Counter(NativePinReferenceScheme.CITIZEN, PinRetries(FINEID_PIN_TRY_LIMIT)),
                ),
            )
        val sources =
            listOf(
                REQUESTER.copy(insertion = RappCardLifetime.Insertion(REQUESTER.insertion.route)),
                REQUESTER.copy(insertion = RappCardLifetime.Insertion(RappCardRoute.Usb(0, true))),
                REQUESTER.copy(pairing = OTHER_PAIR),
                null,
            )
        for (next in sources) {
            val cache = AuthenticationPinCache()
            var requester: RappPin1Requester? = REQUESTER
            val custody = RappPin1Custody(cache) { requester }
            acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
            val generation = custody.generation
            checkNotNull(custody.held(CARD_A)).use { checkedOut ->
                checkedOut.copy().use { moved ->
                    requester = next
                    assertFalse(moved.isLive())
                    assertFalse(custody.holds(checkedOut, CARD_A))
                    assertFalse(custody.hold(checkedOut, retention, generation))
                    custody.revokeRemote()
                    requester = REQUESTER
                    assertFalse(moved.isLive())
                    assertFalse(custody.hold(checkedOut, retention, generation))
                }
            }
            assertNull(custody.held(CARD_A))
        }
    }

    @Test
    fun onlyAFullOrVerifiedCounterForThisSchemeGrantsRetention() {
        val estonian = openedAt(ESTONIAN_PIN_TRY_LIMIT).copy(referenceScheme = NativePinReferenceScheme.ESTONIAN)
        assertNotNull(Pin1Retention.fromPreflight(CARD_A, estonian))
        assertNotNull(Pin1Retention.fromPreflight(CARD_A, estonian.copy(state = NativePin1State.Verified)))
        assertNull(Pin1Retention.fromPreflight(CARD_A, openedAt(ESTONIAN_PIN_TRY_LIMIT)))
        assertNull(Pin1Retention.fromPreflight(CARD_A, estonian.copy(retryFloorPermits = false)))
        assertNull(Pin1Retention.fromPreflight(CARD_A, estonian.copy(state = NativePin1State.NoInformation)))
        assertNull(Pin1Retention.fromPreflight(CARD_A, null))
    }

    @Test
    fun aFreshEntryCannotMixTheFirstUsbIdentityAndAReplacementCardsCounter() =
        runBlocking {
            val source = RappPin1Requester(PAIR, RappCardLifetime.Insertion(RappCardRoute.Usb(0, true)))
            var current = source
            val custody = RappPin1Custody(AuthenticationPinCache()) { current }
            val attempt = RappPin1Attempt(custody, source) { current == source }
            val observed =
                attempt.read(
                    expected = CARD_A,
                    held = false,
                    identity = { CARD_A },
                    preflight = {
                        current = source.copy(insertion = RappCardLifetime.Insertion(RappCardRoute.Usb(1, true)))
                        openedAt(FINEID_PIN_TRY_LIMIT)
                    },
                    fallback = { error("another reader cannot supply the count") },
                    unlock = { error("the insertion already ended") },
                )
            assertNull(observed)
            assertFalse(attempt.live())
        }

    @Test
    fun clearingCustodyDuringIdentityReadStopsBeforeProbingTheCounter() =
        runBlocking {
            val cache = AuthenticationPinCache()
            val custody = RappPin1Custody(cache) { REQUESTER }
            val attempt = RappPin1Attempt(custody, REQUESTER) { true }
            val observed =
                attempt.read(
                    expected = CARD_A,
                    held = false,
                    identity = {
                        cache.clear()
                        CARD_A
                    },
                    preflight = { error("a stale attempt cannot read a counter") },
                    fallback = { error("a stale attempt cannot read a counter") },
                    unlock = { error("a stale attempt cannot wait") },
                )
            assertNull(observed)
        }

    @Test
    fun aReducedOrUnreadableCounterRevokesCheckoutBeforeAnyWaitForUnlock() =
        runBlocking {
            for (counter in listOf(openedAt(ONE_ATTEMPT_SPENT), null)) {
                val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
                acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
                checkNotNull(custody.held(CARD_A)).use { pin ->
                    val attempt = RappPin1Attempt(custody, REQUESTER) { pin.isLive() }
                    val observed =
                        attempt.read(
                            expected = CARD_A,
                            held = true,
                            identity = { CARD_A },
                            preflight = { counter },
                            fallback = { error("a second observation cannot grant reuse") },
                            unlock = { error("the checkout should already have ended") },
                        )
                    assertNull(checkNotNull(observed).retention)
                    assertFalse(pin.isLive())
                    assertFalse(attempt.live())
                }
            }
        }

    @Test
    fun aFreshEntryCannotRegainRetentionByUnlockingAfterAReducedCounter() =
        runBlocking {
            val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
            val attempt = RappPin1Attempt(custody, REQUESTER) { true }
            var locked = true
            val observed =
                attempt.read(
                    expected = CARD_A,
                    held = false,
                    identity = { CARD_A },
                    preflight = { openedAt(if (locked) ONE_ATTEMPT_SPENT else FINEID_PIN_TRY_LIMIT) },
                    fallback = { error("both observations supplied a counter") },
                    unlock = { locked.also { locked = false } },
                )
            assertNull(checkNotNull(observed).retention)
            assertTrue(attempt.live())
        }

    @Test
    fun lateRefusalOrSuccessCannotReplaceOrInvalidateANewerApprovalInTheSameGeneration() {
        val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
        val attempt = RappPin1Attempt(custody, REQUESTER) { true }
        val lease = checkNotNull(attempt.lease)
        val retention =
            checkNotNull(
                Pin1Retention.of(
                    CARD_A,
                    Pin1Counter(NativePinReferenceScheme.CITIZEN, PinRetries(FINEID_PIN_TRY_LIMIT)),
                ),
            ).forRequester(REQUESTER, lease)
        acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
        assertTrue(custody.generation == lease.generation)
        assertFalse(attempt.live())
        syntheticPin().use { pin ->
            custody.refuse(pin, CARD_A, lease)
            assertNull(custody.invalidate(lease))
            assertFalse(custody.hold(pin, retention, lease.generation))
            assertFalse(custody.refused(pin, CARD_A))
        }
        checkNotNull(custody.held(CARD_A)).use { assertTrue(it.isLive()) }
    }

    @Test
    fun transportFailureDoesNotRestoreTheCheckedOutPin() {
        val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
        acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
        checkNotNull(custody.held(CARD_A)).use { pin ->
            val attempt = RappPin1Attempt(custody, REQUESTER) { pin.isLive() }
            val outcome = RappBridgeOutcome.Send(byteArrayOf(), close = null)
            val sent = outcome.transmit { throw IOException() }
            assertFalse(sent)
            assertFalse(attempt.queued(outcome.takeIf { sent }))
            assertFalse(pin.isLive())
        }
        assertNull(custody.held(CARD_A))
    }

    @Test
    fun aOneShotSignatureCannotInheritAnUnrelatedLiveNfcWatch() {
        val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
        val attempt = RappPin1Attempt(custody, REQUESTER) { true }
        assertFalse(attempt.continuous(null))
        assertFalse(attempt.continuous { false })
        assertTrue(attempt.continuous { true })
    }

    @Test
    fun revokingAnotherComputerLeavesOnlyTheApprovedPairingInCustody() {
        var current = REQUESTER
        val custody = RappPin1Custody(AuthenticationPinCache()) { current }
        acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
        custody.revokePairing(OTHER_PAIR)
        checkNotNull(custody.held(CARD_A)).use { pin ->
            custody.revokePairing(OTHER_PAIR)
            assertTrue(custody.holds(pin, CARD_A))
            current = REQUESTER.copy(pairing = OTHER_PAIR)
            custody.revokePairing(PAIR)
            current = REQUESTER
            assertFalse(pin.isLive())
        }
        acceptEntered(custody, syntheticPin(), NativePin1State.Verified)
        current = REQUESTER.copy(pairing = OTHER_PAIR)
        custody.revokePairing(PAIR)
        current = REQUESTER
        assertNull(custody.held(CARD_A))
    }

    @Test
    fun aLockAfterVerifyWaitsThenRechecksWithoutAnotherCredentialCommand() =
        runBlocking {
            val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
            val attempt = RappPin1Attempt(custody, REQUESTER) { true }
            var locked = true
            val events = mutableListOf<String>()
            val ready =
                attempt.readyToSign(
                    deadline = UNLOCK_LIMIT_MS,
                    now = { 0UL },
                    locked = { locked },
                    unlock = {
                        events.add("unlock")
                        locked = false
                    },
                    recheck = { events.add("read") },
                )
            assertTrue(ready)
            assertTrue(events == listOf("unlock", "read"))
            locked = true
            assertTrue(attempt.mayComplete(held = true, nfcPresence = { true }))
            assertFalse(attempt.mayComplete(held = true, nfcPresence = { false }))
            assertFalse(attempt.commandAllowed(locked))
            assertNotNull(custody.invalidate(attempt.lease))
            assertFalse(attempt.mayComplete(held = false, nfcPresence = null))
        }

    @Test
    fun unlockCannotExtendTheDeadlineOrTransferAnAttemptToANewLease() =
        runBlocking {
            for (expire in listOf(true, false)) {
                val cache = AuthenticationPinCache()
                val custody = RappPin1Custody(cache) { REQUESTER }
                val attempt = RappPin1Attempt(custody, REQUESTER) { true }
                var now = 0UL
                val ready =
                    attempt.readyToSign(
                        deadline = UNLOCK_LIMIT_MS,
                        now = { now },
                        locked = { true },
                        unlock = {
                            if (expire) now = UNLOCK_LIMIT_MS else cache.clear()
                        },
                        recheck = { error("the original attempt already ended") },
                    )
                assertFalse(ready)
            }
        }

    @Test
    fun failedReadAfterUnlockDoesNotAuthorizeSigning() =
        runBlocking {
            val custody = RappPin1Custody(AuthenticationPinCache()) { REQUESTER }
            val attempt = RappPin1Attempt(custody, REQUESTER) { true }
            var locked = true
            val ready =
                attempt.readyToSign(
                    deadline = UNLOCK_LIMIT_MS,
                    now = { 0UL },
                    locked = { locked },
                    unlock = { locked = false },
                    recheck = { false },
                )
            assertFalse(ready)
        }

    private fun attemptsLeft(channel: NativeCardSessionMaterial): Pin1Counter? =
        channel.cachedPin1Preflight()?.counter()

    private fun openedAt(attempts: Int): NativePin1Preflight =
        NativePin1Preflight(
            referenceScheme = NativePinReferenceScheme.CITIZEN,
            state = NativePin1State.Remaining(PinRetries(attempts)),
            retryFloorPermits = true,
        )

    /** The first authentication: the holder enters [pin], the card accepts it, and custody holds it. */
    private fun acceptEntered(
        custody: RappPin1Custody,
        pin: Pin1Submission,
        before: NativePin1State,
    ) {
        pin.use {
            val retention = Pin1Retention.of(CARD_A, before.counter(NativePinReferenceScheme.CITIZEN))
            assertTrue(custody.admits(CARD_A, heldFor = null, retention = retention))
            assertFalse("an entered PIN is verified on the card", custody.holds(it, CARD_A))
            assertTrue(custody.hold(it, checkNotNull(retention), custody.generation))
        }
    }

    private companion object {
        val PAIR = checkNotNull(RappPairId.fromWire(ByteArray(RappPairId.SIZE)))
        val OTHER_PAIR = checkNotNull(RappPairId.fromWire(ByteArray(RappPairId.SIZE) { 1 }))
        val REQUESTER = RappPin1Requester(PAIR, RappCardLifetime.Insertion(RappCardRoute.Nfc(0L)))
        const val LATER_AUTHENTICATIONS = 3
        const val PIN_COMMANDS_PER_AUTHENTICATION = 2
        const val ONE_ATTEMPT_SPENT = FINEID_PIN_TRY_LIMIT - 1
        const val UNLOCK_LIMIT_MS = 5_000UL
        val CARD_A =
            checkNotNull(AuthenticationCardIdentity.of("synthetic authentication certificate A".encodeToByteArray()))
        val CARD_B =
            checkNotNull(AuthenticationCardIdentity.of("synthetic authentication certificate B".encodeToByteArray()))

        fun syntheticPin(): Pin1Submission =
            Pin1Submission.from(CharArray(PIN1_MINIMUM_LENGTH) { '0' }.concatToString())
    }
}
