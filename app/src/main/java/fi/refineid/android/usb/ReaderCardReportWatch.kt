// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb

/**
 * A change in the local CAN prompt has no effect on RAPP capabilities. Reporting it
 * would cause fresh signing checks while the reader is working on a travel request.
 * An explicit refresh of the same snapshot still requests a status report.
 */
internal class ReaderCardReportWatch {
    private var generation: Int? = null
    private var last: UsbReaderSnapshot? = null

    fun shouldReport(
        snapshot: UsbReaderSnapshot,
        insertion: Int,
    ): Boolean {
        val previous = last
        val accessOnly =
            insertion == generation && previous != null &&
                previous.accessKnown != snapshot.accessKnown &&
                previous.copy(accessKnown = snapshot.accessKnown) == snapshot
        last = snapshot
        generation = insertion
        return !accessOnly
    }
}
