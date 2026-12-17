// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import uniffi.refineid_rapp.RappProgressEvent

/**
 * This phone's keyguard as the custodian reads it (ADR 0040).
 *
 * Locked means the keyguard is showing, whatever secures it: a secure lock,
 * a swipe, or a lock a trust agent would let through. That is the state in
 * which no activity of this app can reach the holder, so a request that
 * needs the holder at the phone waits until the keyguard is dismissed.
 */
internal interface RappKeyguard {
    /** Whether the keyguard is showing now. */
    val isLocked: Boolean

    /** Returns once the keyguard is dismissed; at once when it is not showing. */
    suspend fun awaitUnlocked()
}

/** RAPP v26.11.8 section 8.2 item 3. One progress event per continuous unlock wait. */
internal object RappUnlockGate {
    suspend fun awaitUnlocked(
        keyguard: RappKeyguard,
        action: RappAuthAction,
        progress: (RappProgressEvent) -> Unit,
        tell: suspend (RappAuthAction) -> Unit,
        withdraw: suspend () -> Unit,
    ): Boolean {
        currentCoroutineContext().ensureActive()
        if (!keyguard.isLocked) return false
        do {
            progress(RappProgressEvent.WAITING_FOR_UNLOCK)
            try {
                tell(action)
                while (keyguard.isLocked) keyguard.awaitUnlocked()
            } finally {
                withdraw()
            }
            currentCoroutineContext().ensureActive()
        } while (keyguard.isLocked)
        return true
    }
}
