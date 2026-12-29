// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.passkey

import fi.refineid.android.core.AuthenticationCardReads
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.Pin1Submission
import kotlinx.coroutines.runBlocking

/**
 * PIN 1 custody for passkey ceremonies. The browser a page runs in has already
 * asked for PIN 1, and the app holds it for the card while the counter read
 * pristine, so a ceremony uses that PIN instead of asking a second time. A PIN
 * the card accepts in a ceremony is held under the same rule, and digits the
 * card rejected are never offered again.
 */
internal class PasskeyPinCustody(
    private val cache: AuthenticationPinCache,
) {
    class Approval(
        val retention: Pin1Retention,
        val generation: Long,
        val live: () -> Boolean,
    )

    /** Bind the eligibility check to the presence that supplied both answers. */
    fun retention(service: AuthenticationCardService): Approval? =
        runBlocking {
            val generation = cache.generation
            val card = AuthenticationCardReads.identity(service) ?: return@runBlocking null
            val attempts = AuthenticationCardReads.pin1AttemptsLeft(service)
            val retention = Pin1Retention.of(card, attempts) ?: return@runBlocking null
            if (generation == cache.generation) Approval(retention, generation) { service.hasLiveCard } else null
        }

    fun held(approval: Approval): Pin1Submission? {
        if (!approval.live() || approval.generation != cache.generation) return null
        return cache.take(approval.retention.card)
    }

    /** Keeps digits the card just accepted; takes ownership of [digits]. */
    fun keep(
        approval: Approval?,
        digits: ByteArray,
    ) {
        if (approval == null || !approval.live()) {
            digits.fill(0)
            return
        }
        cache.recordVerified(digits, approval.retention, approval.generation)
    }

    /** Remembers digits the card rejected; takes ownership of [digits]. */
    fun reject(digits: ByteArray) {
        cache.recordRejected(digits)
    }
}
