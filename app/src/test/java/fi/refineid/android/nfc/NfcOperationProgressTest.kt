// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import fi.refineid.android.core.ActivationReport
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.nfc.NfcOperationProgress.Work
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcOperationProgressTest {
    private val progress = NfcOperationProgress()
    private val percent get() =
        progress.frames.display.value
            ?.percent
    private var submitted = 0

    private val channel =
        object : NfcCardChannel {
            override val maximumTransceiveLength = SHORT_APDU_CAPACITY

            override fun transceive(command: ByteArray): NfcTransceiveResult {
                if (submitted++ == 0) assertEquals(0, percent)
                return NfcTransceiveResult.Response(byteArrayOf(SUCCESS, 0))
            }
        }

    @Test
    fun successfulPublicPaceRoundsAndAcceptedBytesAdvanceTheSameOpen() {
        progress.observe(Work.OPEN, { it }) {
            val exchange = NfcNativeBlockExchange(channel)
            exchange.exchangePublic(byteArrayOf(PLAIN, SELECT, 0, 0))
            assertEquals(CONTACT, percent)
            repeat(CHAINED_ROUNDS) { index ->
                exchange.exchangePublic(byteArrayOf(CHAINED, GENERAL_AUTHENTICATE, 0, 0))
                assertEquals(CONTACT * (index + 2), percent)
            }
            exchange.exchangePublic(byteArrayOf(PLAIN, GENERAL_AUTHENTICATE, 0, 0))
            assertEquals(HALF, percent)
            exchange.readProgress(1, 2)
            assertEquals(THREE_QUARTERS, percent)
            exchange.readProgress(0, 2)
            exchange.readProgress(1, 0)
            assertEquals(THREE_QUARTERS, percent)
            exchange.readProgress(Int.MAX_VALUE, Int.MAX_VALUE)
            assertEquals(TravelObserver.FULL_PERCENT - 1, percent)
            true
        }
        assertEquals(1 + CHAINED_ROUNDS + 1, submitted)
        assertEquals(TravelObserver.FULL_PERCENT, percent)
        assertNull(NfcOperationProgress.onWorker())
    }

    @Test
    fun noWireExchangeStartsNoMeterAndCredentialFailureCannotCompleteOne() {
        progress.observe(Work.SESSION, { it }) { true }
        assertNull(percent)
        progress.observe(Work.SESSION, { it }) {
            val exchange = NfcNativeBlockExchange(channel)
            exchange.exchangeCredential(byteArrayOf(CHAINED, GENERAL_AUTHENTICATE, 0, 0))
            assertEquals(THREE_QUARTERS, percent)
            false
        }
        assertEquals(1, submitted)
        assertNull(percent)
        assertNull(NfcOperationProgress.onWorker())
    }

    @Test
    fun unsuccessfulAndUnrelatedRoundsDoNotAdvanceTheHandshake() {
        val transfer = progress.start(Work.OPEN)
        try {
            transfer.sending()
            transfer.reply(PLAIN.toInt(), SELECT.toInt(), true)
            transfer.reply(CHAINED.toInt(), GENERAL_AUTHENTICATE.toUByte().toInt(), false)
            transfer.reply(PLAIN.toInt(), GENERAL_AUTHENTICATE.toUByte().toInt(), true)
            assertEquals(CONTACT, percent)
        } finally {
            transfer.finish(false)
        }
        assertNull(percent)
    }

    @Test
    fun clearingOrReplacingAnOperationRejectsLateCallbacks() {
        val first = progress.start(Work.SESSION)
        try {
            first.sending()
            progress.clear()
            first.sending()
            first.bytes(1, 1)
            assertNull(percent)
            progress.observe(Work.PROBE, { it }) {
                NfcNativeBlockExchange(channel).exchangePublic(byteArrayOf(PLAIN, SELECT, 0, 0))
                assertEquals(HALF, percent)
                true
            }
            assertSame(first, NfcOperationProgress.onWorker())
        } finally {
            first.finish(false)
        }
        assertEquals(TravelObserver.FULL_PERCENT, percent)
        assertNull(NfcOperationProgress.onWorker())
    }

    @Test
    fun lateConnectionFromCancelledProbeCannotReplaceANewerTransfer() {
        val original = Any()
        var generation = original
        val valid = { generation === original }
        progress.observeWhile(Work.PROBE, valid, { it }) {
            val probe = checkNotNull(NfcOperationProgress.onWorker())
            probe.sending()
            assertEquals(0, percent)
            generation = Any()
            probe.receivedUsbFrame()
            assertNull(percent)
            true
        }
        progress.clear()
        val newer = progress.start(Work.OPEN)
        try {
            newer.sending()
            newer.receivedUsbFrame()
            progress.observeWhile(Work.PROBE, valid, { it }) {
                val stale = checkNotNull(NfcOperationProgress.onWorker())
                stale.sending()
                stale.bytes(1, 1)
                assertEquals(HALF, percent)
                true
            }
            assertEquals(HALF, percent)
        } finally {
            newer.finish(false)
        }
        assertNull(percent)
    }

    @Test
    fun timeoutCanCancelTheDisplayWhileTheWorkerStillOwnsTheTransfer() {
        val transfer = progress.start(Work.SESSION)
        try {
            transfer.sending()
            assertEquals(0, percent)
            Thread { transfer.cancelDisplay() }.apply {
                start()
                join()
            }
            assertNull(percent)
            assertSame(transfer, NfcOperationProgress.onWorker())
            transfer.sending()
            transfer.receivedUsbFrame()
            assertNull(percent)
        } finally {
            transfer.finish(true)
        }
        assertNull(percent)
        assertNull(NfcOperationProgress.onWorker())
    }

    @Test
    fun cancelledRemotePromptCannotPublishLateOperationsWhileTheWorkerDrains() {
        val prompts = NfcTapPrompts()
        val meter = NfcOperationProgress { prompts.progressAllowed }
        val release = checkNotNull(prompts.beginRemote(localWaiting = false))
        meter.observe(Work.OPEN, { it }) {
            checkNotNull(NfcOperationProgress.onWorker()).sending()
            release.cancelProgress(meter)
            true
        }
        assertNull(meter.frames.display.value)
        meter.observe(Work.OPEN, { it }) {
            checkNotNull(NfcOperationProgress.onWorker()).sending()
            true
        }
        assertNull(meter.frames.display.value)
        val next = checkNotNull(prompts.beginRemote(localWaiting = false))
        release.cancelProgress(meter)
        release()
        assertTrue(prompts.progressAllowed)
        assertTrue(prompts.remoteActive)
        next()
        assertFalse(prompts.remoteActive)
    }

    @Test
    fun exceptionClearsMeterAndWorkerScope() {
        val result =
            runCatching {
                progress.observe<Boolean>(Work.SESSION, { it }) {
                    checkNotNull(NfcOperationProgress.onWorker()).sending()
                    error("synthetic transport failure")
                }
            }
        assertTrue(result.isFailure)
        assertNull(percent)
        assertNull(NfcOperationProgress.onWorker())
    }

    @Test
    fun completedManagementExchangeStillRequiresEveryRequestedEditToSucceed() {
        assertFalse(editSucceeded(CardManagementResult.Success(ManageOutcome.Locked)))
        assertTrue(editSucceeded(CardManagementResult.Success(ManageOutcome.Succeeded)))
        val firstOnly = ActivationReport(CardManagementScheme.PUK, ManageOutcome.Succeeded, null)
        val result = CardManagementResult.Success(firstOnly)
        assertTrue(activationSucceeded(result, requestedPin1 = true, requestedPin2 = false))
        assertFalse(activationSucceeded(result, requestedPin1 = true, requestedPin2 = true))
        val partial = CardManagementResult.Success(firstOnly.copy(pin2Outcome = ManageOutcome.Locked))
        assertFalse(activationSucceeded(partial, requestedPin1 = true, requestedPin2 = true))
    }

    private companion object {
        const val PLAIN: Byte = 0
        const val CHAINED: Byte = 0x10
        const val SELECT_OCTET: UByte = 0xA4u
        val SELECT = SELECT_OCTET.toByte()
        const val GENERAL_AUTHENTICATE_OCTET: UByte = 0x86u
        val GENERAL_AUTHENTICATE = GENERAL_AUTHENTICATE_OCTET.toByte()
        const val SUCCESS_OCTET: UByte = 0x90u
        val SUCCESS = SUCCESS_OCTET.toByte()
        const val CHAINED_ROUNDS = 3
        const val CONTACT = 10
        const val HALF = 50
        const val THREE_QUARTERS = 75
    }
}

private const val SHORT_APDU_CAPACITY = 256
