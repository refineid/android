// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull

/** A single sealed response frame. Skipping it would break the session's sequence. */
internal class TravelDelivery(
    private val authorized: () -> Boolean,
) {
    @Volatile
    private var abort: (() -> Unit)? = null

    fun onAbort(cancel: () -> Unit) {
        abort = cancel
        if (!live()) cancel()
    }

    /** Revocation must also stop a blocked writer before the next timer tick. */
    fun cancel() {
        if (sent.complete(false)) abort?.invoke()
    }

    private val sent = CompletableDeferred<Boolean>()

    fun live(): Boolean = !sent.isCompleted && authorized()

    fun finish(delivered: Boolean) {
        sent.complete(delivered && authorized())
    }

    /** Abort even on a stalled socket or missing final BLE acknowledgement. */
    suspend fun await(): Boolean {
        var success = false
        try {
            while (true) {
                if (!authorized()) return false
                val result = withTimeoutOrNull(CHECK_INTERVAL_MS) { sent.await() }
                if (result != null) {
                    success = result && authorized()
                    return success
                }
            }
        } finally {
            if (!success) cancel()
        }
    }

    private companion object {
        const val CHECK_INTERVAL_MS = 100L
    }
}
