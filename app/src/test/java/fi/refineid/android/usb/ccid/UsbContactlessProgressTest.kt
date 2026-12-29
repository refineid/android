// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import fi.refineid.android.core.TravelObserver
import fi.refineid.android.nfc.NfcOperationProgress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

class UsbContactlessProgressTest {
    private val pad = UsbContactlessProgress()
    private val frames = pad.worker.frames

    @Test
    fun aContactCardAnIdlePollAndACacheHitHaveNoMeter() {
        var calls = 0
        val contact =
            pad.observe(succeeded = { it }) {
                calls++
                UsbContactlessProgress.sending()
                UsbContactlessProgress.received()
                assertNull(frames.display.value)
                true
            }
        assertTrue(contact)
        pad.bind { true }
        UsbContactlessProgress.sending()
        UsbContactlessProgress.received()
        assertTrue(pad.observe(succeeded = { it }) { true })
        assertNull(frames.display.value)
        assertEquals(1, calls)
    }

    @Test
    fun actualCertificateBytesAdvanceAfterTheFirstResponseAndOnlyCheckedSuccessFinishes() {
        pad.bind { true }
        val opened =
            pad.observe(work = NfcOperationProgress.Work.OPEN, succeeded = { it }) {
                UsbContactlessProgress.sending()
                assertEquals(0, frames.display.value?.percent)
                UsbContactlessProgress.received()
                assertEquals(READER_REPLY, frames.display.value?.percent)
                UsbContactlessProgress.readProgress(HALF_FILE, FILE_SIZE)
                assertEquals(HALF_CERTIFICATE, frames.display.value?.percent)
                UsbContactlessProgress.received()
                UsbContactlessProgress.readProgress(FILE_SIZE + 1, FILE_SIZE)
                assertEquals(HALF_CERTIFICATE, frames.display.value?.percent)
                UsbContactlessProgress.readProgress(FILE_SIZE, FILE_SIZE)
                assertEquals(TravelObserver.FULL_PERCENT - 1, frames.display.value?.percent)
                true
            }
        assertTrue(opened)
        val frame = checkNotNull(frames.display.value)
        assertTrue(frame.complete)
        frames.rendered(frame)
        assertNull(frames.display.value)
        val callback =
            UsbContactlessProgress::class.java.getDeclaredMethod(
                "readProgress",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
            )
        assertTrue(Modifier.isStatic(callback.modifiers))
    }

    @Test
    fun aFailedOperationAndARemovalCannotPublishCompletion() {
        var inserted = true
        pad.bind { inserted }
        val failed =
            pad.observe(succeeded = { it }) {
                UsbContactlessProgress.sending()
                UsbContactlessProgress.received()
                false
            }
        assertFalse(failed)
        assertNull(frames.display.value)
        val result =
            pad.observe(succeeded = { it }) {
                UsbContactlessProgress.sending()
                inserted = false
                true
            }
        assertTrue(result)
        assertNull(frames.display.value)
    }

    @Test
    fun aCancelledReadOrReaderResetDiscardsEvenALateSuccessfulReturn() {
        pad.bind { true }
        var active = true
        pad.observe(live = { active }, succeeded = { true }) {
            UsbContactlessProgress.sending()
            active = false
            UsbContactlessProgress.received()
        }
        assertNull(frames.display.value)
        pad.observe(succeeded = { true }) {
            UsbContactlessProgress.sending()
            pad.clear()
            UsbContactlessProgress.sending()
            UsbContactlessProgress.readProgress(FILE_SIZE, FILE_SIZE)
        }
        assertNull(frames.display.value)
        pad.unbind()
        pad.observe(succeeded = { true }) { UsbContactlessProgress.sending() }
        assertNull(frames.display.value)
    }

    @Test
    fun aTimeoutRetiresTheStalledReadWithoutTouchingTheNextObservation() {
        pad.bind { true }
        val observation = UsbContactlessProgress.Observation()
        pad.observe(observation = observation, succeeded = { true }) {
            UsbContactlessProgress.sending()
            UsbContactlessProgress.received()
            assertEquals(READER_REPLY, frames.display.value?.percent)
            observation.cancel()
            assertNull(frames.display.value)
            UsbContactlessProgress.readProgress(FILE_SIZE, FILE_SIZE)
        }
        assertNull(frames.display.value)
        pad.observe(succeeded = { true }) {
            UsbContactlessProgress.sending()
            observation.cancel()
            assertEquals(0, frames.display.value?.percent)
        }
        assertTrue(checkNotNull(frames.display.value).complete)
    }

    @Test
    fun aTimeoutBeforeTheWorkerStartsCannotPublishAFrame() {
        pad.bind { true }
        val observation = UsbContactlessProgress.Observation()
        observation.cancel()
        pad.observe(observation = observation, succeeded = { true }) {
            UsbContactlessProgress.sending()
            UsbContactlessProgress.received()
            assertNull(frames.display.value)
        }
        assertNull(frames.display.value)
    }

    @Test
    fun aThrownOperationCannotLeaveItsWorkerBoundToALaterTravelRead() {
        pad.bind { true }
        val failed =
            runCatching {
                pad.observe<Boolean>(succeeded = { it }) {
                    UsbContactlessProgress.sending()
                    error("synthetic transfer failure")
                }
            }
        assertTrue(failed.isFailure)
        assertNull(NfcOperationProgress.onWorker())
        UsbContactlessProgress.sending()
        UsbContactlessProgress.received()
        assertNull(frames.display.value)
    }

    private companion object {
        const val FILE_SIZE = 1024
        const val HALF_FILE = FILE_SIZE / 2
        const val READER_REPLY = 50
        const val HALF_CERTIFICATE = 75
    }
}
