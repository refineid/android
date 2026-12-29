// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.concurrent.TimeoutException

class CcidSlotEventTest {
    @Test
    fun idleTimeoutKeepsWaitingOnTheSameRequest() {
        val packet = ByteBuffer.allocate(2)
        var idle = true
        var ready = false
        val event =
            CcidSlotEvent.await(packet, { true }, { ready = true }) {
                if (idle) {
                    idle = false
                    throw TimeoutException()
                }
                assertTrue(ready)
                packet.put(NOTIFY).put(PRESENT)
                true
            }
        assertEquals(CcidSlotEvent.UNCHANGED, event)
    }

    @Test
    fun initialInsertionIsConsumedBeforeSignallingReadiness() {
        val packet = ByteBuffer.allocate(2)
        var ready = false
        val event =
            CcidSlotEvent.await(packet, { true }, { ready = true }) {
                packet.put(NOTIFY).put(CHANGED_PRESENT)
                true
            }
        assertEquals(CcidSlotEvent.CHANGED, event)
        assertFalse(ready)
    }

    @Test
    fun changedAndPresentInvalidatesTheEarlierCheckoutWithoutReportingAbsence() {
        val access = UsbTravelAccess(monitorsRemoval = true) { true }
        val before = access.checkout()
        val state = receive(NOTIFY, CHANGED_PRESENT)
        assertEquals(CcidSlotEvent.CHANGED, state)
        if (state == CcidSlotEvent.CHANGED) access.clear()
        assertFalse(before.live())
        assertTrue(access.checkout().live())
        assertTrue(access.monitorsRemoval)
    }

    @Test
    fun absenceAndHardwareFailureWithdrawTheCard() {
        assertEquals(CcidSlotEvent.REMOVED, receive(NOTIFY, 0))
        assertEquals(CcidSlotEvent.REMOVED, receive(NOTIFY, CHANGED_ABSENT))
        assertEquals(CcidSlotEvent.REMOVED, receive(HARDWARE_ERROR, 0))
    }

    @Test
    fun stoppedUnknownShortOrUnexpectedCompletionCannotSustainPresence() {
        assertEquals(CcidSlotEvent.LOST, receive(0, PRESENT))
        assertEquals(CcidSlotEvent.LOST, receive(NOTIFY))
        val buffer = ByteBuffer.allocate(2).put(NOTIFY).put(PRESENT)
        assertEquals(CcidSlotEvent.LOST, CcidSlotEvent.await(buffer, { true }) { false })
        assertEquals(CcidSlotEvent.LOST, CcidSlotEvent.await(buffer, { false }) { error("Stopped") })
    }

    private fun receive(vararg bytes: Byte): CcidSlotEvent =
        CcidSlotEvent.await(ByteBuffer.allocate(bytes.size).put(bytes), { true }) { true }

    private companion object {
        const val NOTIFY: Byte = 0x50
        const val HARDWARE_ERROR: Byte = 0x51
        const val PRESENT: Byte = 1
        const val CHANGED_ABSENT: Byte = 2
        const val CHANGED_PRESENT: Byte = 3
    }
}
