// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import java.util.concurrent.atomic.AtomicReference

/** One explicit home-screen read. No session cache owns the candidate CAN. */
internal class ForegroundDocumentRead(
    entry: CanSubmission,
    private val current: () -> Boolean,
    private val update: (Int, Int) -> Unit,
    /** Prepare optional passport images on the NFC worker before main-thread delivery. */
    val preparePassport: (TravelResult) -> Unit = {},
    private val complete: (TravelResult?) -> Unit,
) : AutoCloseable {
    private val pending = AtomicReference(entry)

    val observer =
        TravelObserver(current) { accepted, total ->
            update(accepted, total)
            current()
        }

    fun take(): CanSubmission? = pending.getAndSet(null)

    fun finish(result: TravelResult?) {
        if (current()) complete(result) else result?.close()
        close()
    }

    override fun close() {
        take()?.close()
    }
}
