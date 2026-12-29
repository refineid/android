// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import fi.refineid.android.core.AuthenticationPinCache
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class UsbCardSlotTest {
    private val cache = AuthenticationPinCache()
    private var present = true
    private val slot = UsbCardSlot(true, cache::clear) { present }

    @Test
    fun initialInterruptDuringOpenDoesNotScheduleAnotherProbe() {
        val lease = cache.lease
        val events = CcidSlotObservation()
        events.record(CcidSlotEvent.CHANGED, established = false)
        events.observe { error("Initial insertion must not reopen the reader") }
        assertTrue(slot.capture()())
        assertTrue(slot.continuous)
        assertSame(lease, cache.lease)
    }

    @Test
    fun aChangeDuringPreflightIsDeliveredOnceWhenTheInterfaceIsSelected() {
        for (event in listOf(CcidSlotEvent.CHANGED, CcidSlotEvent.REMOVED, CcidSlotEvent.LOST)) {
            val events = CcidSlotObservation()
            val received = mutableListOf<CcidSlotEvent>()
            events.record(CcidSlotEvent.CHANGED, established = false)
            events.record(event)
            events.record(CcidSlotEvent.LOST)
            events.observe { received.add(it) }
            events.record(CcidSlotEvent.CHANGED)
            assertEquals(listOf(event), received)
        }
    }

    @Test
    fun coalescedReplacementRevokesBothCheckoutsEvenWhenTheSlotStillReportsPresent() {
        val lease = cache.lease
        val live = slot.capture()
        val travel = slot.travel.checkout()
        assertTrue(slot.continuous)
        val events = CcidSlotObservation()
        events.observe { if (it == CcidSlotEvent.CHANGED) slot.retire() }
        events.record(CcidSlotEvent.CHANGED)
        assertFalse(live())
        assertFalse(travel.live())
        assertNotSame(lease, cache.lease)
        assertFalse(slot.capture()())
        assertFalse(slot.travel.checkout().live())
        assertFalse(slot.continuous)
    }

    @Test
    fun neitherCheckoutCanBeUsedWhileInvalidationIsRunning() {
        for (invalidate in listOf(UsbCardSlot::monitoringLost, UsbCardSlot::retire)) {
            lateinit var checkRevocation: () -> Unit
            val reader = UsbCardSlot(true, { checkRevocation() }) { true }
            val pin = reader.capture()
            val travel = reader.travel.checkout()
            var checked = false
            checkRevocation = {
                assertFalse(reader.continuous)
                assertFalse(reader.capture()())
                assertFalse(pin())
                assertFalse(travel.live())
                checked = true
            }
            invalidate(reader)
            assertTrue(checked)
            assertFalse(travel.live())
        }
    }

    @Test
    fun monitoringFailureRevokesHeldAccessButPermitsFreshInput() {
        val lease = cache.lease
        val live = slot.capture()
        val travel = slot.travel.checkout()
        slot.monitoringLost()
        assertFalse(live())
        assertFalse(travel.live())
        assertNotSame(lease, cache.lease)
        assertTrue(slot.capture()())
        assertFalse(slot.continuous)
        val polling = UsbCardSlot(false, cache::clear) { present }
        assertTrue(polling.capture()())
        assertFalse(polling.continuous)
    }

    @Test
    fun removalEndsImmediatelyAndDelayedNotificationsCannotClearALaterLease() {
        val lease = cache.lease
        val live = slot.capture()
        present = false
        assertFalse(live())
        assertFalse(slot.continuous)
        slot.retire()
        val replacement = cache.lease
        assertNotSame(lease, replacement)
        present = true
        slot.monitoringLost()
        slot.retire()
        assertFalse(live())
        assertFalse(slot.capture()())
        assertSame(replacement, cache.lease)
    }

    @Test
    fun forgettingTravelAccessDoesNotRevokeAnUninterruptedAuthentication() {
        val lease = cache.lease
        val live = slot.capture()
        val travel = slot.travel.checkout()
        slot.travel.clear()
        assertFalse(travel.live())
        assertTrue(live())
        assertSame(lease, cache.lease)
    }
}
