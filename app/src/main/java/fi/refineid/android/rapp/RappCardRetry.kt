// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.PinRetries
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.selects.select

/**
 * A card command that presents a PIN, tried again once the card is back.
 *
 * A card reported ready when the request arrived can have left the field
 * since, and the command then fails without an answer: before the card saw
 * it, or after the card counted it. The request waits for the card as any
 * other request does and reads the PIN's attempts again; it runs the command
 * once more only when the count it read before the first run shows the card
 * did not count it (credential custody, RAPP v26.12.29 section 10.2). A
 * second miss is the answer.
 */
internal object RappCardRetry {
    /** Dismissing a tap stops both readers' waits, even when no card arrives. */
    suspend fun awaitReady(
        cancelled: Deferred<Unit>,
        awaitCardReady: suspend () -> Boolean,
    ): Boolean =
        coroutineScope {
            if (cancelled.isCompleted) return@coroutineScope false
            val ready = async { awaitCardReady() }
            try {
                select {
                    cancelled.onAwait { false }
                    ready.onAwait { it }
                }
            } finally {
                ready.cancel()
            }
        }

    /** What a PIN-presenting command came to. */
    sealed interface Run<out T> {
        /** A known last attempt cannot be spent, including after unlocking. */
        data object RetryFloor : Run<Nothing>

        /** The card answered with [result]. */
        class Answered<T>(
            val result: T,
        ) : Run<T>

        /** The card did not come back within the wait. */
        data object CardMissing : Run<Nothing>

        /** The card counted the PIN: its attempts fell to [attemptsLeft]. The PIN is not sent again. */
        class Counted(
            val attemptsLeft: PinRetries,
        ) : Run<Nothing>

        /** No count shows that the card did not count the PIN, so it is not sent again. */
        data object Unproven : Run<Nothing>
    }

    /**
     * A null command result means the phone locked before dispatch. Recheck
     * the card and counter after unlocking without spending the one retry.
     * Only a command actually sent can have consumed an attempt.
     */
    suspend fun <T : Any> run(
        before: PinRetries?,
        attemptsLeft: suspend () -> PinRetries?,
        command: suspend () -> T?,
        cardLeft: (T) -> Boolean,
        awaitUnlock: suspend () -> Boolean,
        awaitCard: suspend (forcePrompt: Boolean) -> Boolean,
    ): Run<T> {
        var baseline = before
        var sent = false
        var refresh = false
        var forcePrompt = false
        while (true) {
            if (awaitUnlock() || refresh) {
                if (!awaitCard(forcePrompt)) return Run.CardMissing
                forcePrompt = false
                val after = attemptsLeft()
                if (awaitUnlock()) {
                    refresh = true
                    continue
                }
                // Only an unsent command can establish its first baseline after a lock.
                if (!sent && baseline == null) baseline = after
                if (baseline == null || after == null) return Run.Unproven
                if (sent && after < baseline) return Run.Counted(after)
                if (after != baseline) return Run.Unproven
            }
            refresh = true
            if (baseline?.lastAttempt == true) return Run.RetryFloor
            val result = command()
            if (result != null) {
                if (sent || !cardLeft(result)) return Run.Answered(result)
                sent = true
                forcePrompt = true
            }
        }
    }
}
