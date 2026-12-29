// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import fi.refineid.android.core.TravelObserver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcIdentityProgressTest {
    private val progress = NfcIdentityProgress()
    private var current = true

    private val channel =
        object : NfcCardChannel {
            override val maximumTransceiveLength = 0

            override fun transceive(command: ByteArray): NfcTransceiveResult = error("unexpected command")
        }

    @Test
    fun onlyTheInitialCardExchangeAdvancesTheMeterAndSuccessWaitsForRendering() {
        val read = checkNotNull(progress.begin { current })
        val unrelated = NfcNativeBlockExchange(channel)
        unrelated.readProgress(TOTAL, TOTAL)
        assertEquals(0, progress.display.value?.percent)

        val exchange = NfcNativeBlockExchange(channel, read)
        exchange.readProgress(1, TOTAL)
        assertEquals(ONE_THIRD, progress.display.value?.percent)
        val frame = checkNotNull(progress.display.value)
        exchange.readProgress(0, TOTAL)
        exchange.readProgress(1, TOTAL)
        exchange.readProgress(TOTAL, 0)
        exchange.readProgress(TOTAL, 1)
        progress.rendered(frame)
        assertSame(frame, progress.display.value)
        exchange.readProgress(Int.MAX_VALUE, Int.MAX_VALUE)
        assertEquals(ALMOST_DONE, progress.display.value?.percent)

        read.finish(success = true)
        val done = checkNotNull(progress.display.value)
        assertEquals(TravelObserver.FULL_PERCENT, done.percent)
        read.finish(success = false)
        exchange.readProgress(1, TOTAL)
        assertSame(done, progress.display.value)
        progress.rendered(done)
        assertNull(progress.display.value)
    }

    @Test
    fun initialPassportUsesTheSameMeterAndCancelsWithTheForegroundRead() {
        val read = checkNotNull(progress.begin { current })
        val observer = read.passportObserver()
        assertTrue(observer.progress(1, TOTAL))
        assertEquals(ONE_THIRD, progress.display.value?.percent)
        assertTrue(observer.progress(TOTAL, TOTAL))
        assertEquals(ALMOST_DONE, progress.display.value?.percent)
        current = false
        assertFalse(observer.progress(TOTAL, TOTAL))
        read.finish(success = true)
        assertNull(progress.display.value)
    }

    @Test
    fun failureCancellationAndStaleCallbacksCannotPublishSuccess() {
        val read = checkNotNull(progress.begin { current })
        read.accept(1, TOTAL)
        read.finish(success = false)
        assertNull(progress.display.value)
        assertNull(progress.begin { false })
        val cancelled = checkNotNull(progress.begin { true })
        progress.clear()
        cancelled.accept(TOTAL, TOTAL)
        cancelled.finish(success = true)
        assertNull(progress.display.value)
    }

    @Test
    fun aPreviousTapOrItsRenderedFrameCannotRetireAnotherRead() {
        val read = checkNotNull(progress.begin { current })
        read.finish(success = true)
        val oldFrame = checkNotNull(progress.display.value)
        val stale = checkNotNull(progress.begin { true })
        val next = checkNotNull(progress.begin { true })
        stale.accept(TOTAL, TOTAL)
        stale.finish(success = false)
        assertEquals(0, progress.display.value?.percent)
        next.finish(success = true)
        progress.rendered(oldFrame)
        assertTrue(checkNotNull(progress.display.value).complete)
    }

    @Test
    fun usbTakesPriorityBeforeAnyBytesAndAnOverlappingPassiveReadCannotResumeAfterCompletion() {
        val passive = checkNotNull(progress.passiveTap { true }?.invoke())
        passive.accept(1, TOTAL)
        assertTrue(checkNotNull(progress.display.value).passive)
        val queued = checkNotNull(progress.passiveTap { true })

        progress.prioritize(NfcIdentityProgress.Priority.DOCUMENT, true)
        assertNull(progress.display.value)
        assertNull(progress.passiveTap { true })
        progress.prioritize(NfcIdentityProgress.Priority.USB, true)
        progress.prioritize(NfcIdentityProgress.Priority.DOCUMENT, false)
        assertNull(progress.passiveTap { true })
        progress.prioritize(NfcIdentityProgress.Priority.USB, false)

        assertNull(queued())
        passive.accept(TOTAL, TOTAL)
        passive.finish(success = true)
        assertNull(progress.display.value)
        checkNotNull(progress.passiveTap { true }?.invoke())
        assertEquals(0, progress.display.value?.percent)
    }

    @Test
    fun remotePromptSuppressesExistingAndQueuedTapsThroughTheLastDrainedRelease() {
        val prompts = NfcTapPrompts(progress)
        val active = checkNotNull(progress.passiveTap { true }?.invoke())
        val queued = checkNotNull(progress.passiveTap { true })
        val first = checkNotNull(prompts.beginRemote(localWaiting = false))
        assertNull(progress.display.value)
        assertNull(progress.passiveTap { true })
        val second = checkNotNull(prompts.beginRemote(localWaiting = false))
        first()
        assertNull(progress.passiveTap { true })
        second()
        assertNull(queued())
        active.finish(success = true)
        assertNull(progress.display.value)
        checkNotNull(progress.passiveTap { true }?.invoke())
    }

    @Test
    fun remotePromptRetiresCompletedPassiveFrameEvenIfItNeverRenders() {
        val prompts = NfcTapPrompts(progress)
        val passive = checkNotNull(progress.passiveTap { true }?.invoke())
        passive.finish(success = true)
        val complete = checkNotNull(progress.display.value)
        assertTrue(complete.complete)
        assertNull(prompts.beginRemote(localWaiting = true))
        assertSame(complete, progress.display.value)

        val release = checkNotNull(prompts.beginRemote(localWaiting = false))
        assertNull(progress.display.value)
        release()
        checkNotNull(progress.passiveTap { true }?.invoke())
        progress.rendered(complete)
        assertEquals(0, progress.display.value?.percent)
    }

    @Test
    fun suppressingPassiveTapsLeavesForegroundProgressAndCancellationLive() {
        val read = checkNotNull(progress.begin { current })
        val observer = read.passportObserver()
        progress.prioritize(NfcIdentityProgress.Priority.USB, true)
        progress.cancelPassive()
        assertTrue(observer.progress(1, TOTAL))
        assertEquals(ONE_THIRD, progress.display.value?.percent)
        current = false
        assertFalse(observer.progress(TOTAL, TOTAL))
        read.finish(success = true)
        assertNull(progress.display.value)
    }

    private companion object {
        const val TOTAL = 3
        const val ONE_THIRD = 33
        const val ALMOST_DONE = TravelObserver.FULL_PERCENT - 1
    }
}
