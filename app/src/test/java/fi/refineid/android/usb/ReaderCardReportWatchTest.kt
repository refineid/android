// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb

import fi.refineid.android.core.NativePinReferenceScheme
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReaderCardReportWatchTest {
    private val watch = ReaderCardReportWatch()
    private val card =
        UsbReaderSnapshot(
            ReaderConnectionStatus.READY,
            CardPresence.PRESENT,
            referenceScheme = NativePinReferenceScheme.CITIZEN,
        )
    private val withAccess = card.copy(accessKnown = true)

    @Test
    fun onlyChangesInLocalAccessAreSilent() {
        assertTrue(watch.shouldReport(card, 0))
        assertFalse(watch.shouldReport(withAccess, 0))
        assertFalse(watch.shouldReport(card, 0))
        assertTrue(watch.shouldReport(card, 0))
        assertTrue(watch.shouldReport(withAccess.copy(referenceScheme = NativePinReferenceScheme.ORGANIZATIONAL), 0))
        assertTrue(watch.shouldReport(withAccess.copy(pin2RequiresChangeBeforeSigning = true), 0))
    }

    @Test
    fun removalAndNewInsertionRemainVisibleEvenWhenAccessChanges() {
        assertTrue(watch.shouldReport(withAccess, 0))
        assertTrue(watch.shouldReport(card, 1))
        assertFalse(watch.shouldReport(withAccess, 1))
        assertTrue(watch.shouldReport(UsbReaderSnapshot(), 1))
    }
}
