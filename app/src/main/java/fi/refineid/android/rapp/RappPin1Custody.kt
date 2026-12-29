// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.Pin1Lease
import fi.refineid.android.core.Pin1Requester
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.Pin1Submission

/** Pair identity survives reconnection. An insertion does not survive a reader change. */
internal data class RappPin1Requester(
    val pairing: RappPairId,
    val insertion: RappCardLifetime.Insertion,
) : Pin1Requester {
    override fun toString(): String = "RappPin1Requester"
}

/** Shared TLS and Web eID custody for one authenticated pairing and one live card. */
internal class RappPin1Custody(
    private val cache: AuthenticationPinCache?,
    private val current: () -> RappPin1Requester?,
) {
    /**
     * The PIN 1 held for [card], the card this phone holds now, as a fresh
     * submission; null when none is held for it or the card already refused
     * it. A PIN held for another card ends here.
     */
    fun held(card: AuthenticationCardIdentity): Pin1Submission? {
        val custody = cache ?: return null
        val requester = current() ?: return null
        val held = custody.take(card, requester) { current() == requester } ?: return null
        if (custody.isRejected(held, card)) {
            held.close()
            return null
        }
        return held
    }

    /**
     * Whether the PIN in hand may go to [card]: one held for [heldFor], or
     * one the holder entered for this operation when [heldFor] is null.
     * [retention] is the leave [card]'s counter gave before the command;
     * without it, or for a PIN held for another card, nothing stays held,
     * and a held PIN goes nowhere.
     */
    fun admits(
        card: AuthenticationCardIdentity,
        heldFor: AuthenticationCardIdentity?,
        retention: Pin1Retention?,
        expected: Pin1Lease? = lease,
    ): Boolean {
        val heldElsewhere = heldFor != null && heldFor != card
        if (heldFor != null && (retention == null || heldElsewhere)) invalidate(expected)
        return heldFor == null || (!heldElsewhere && retention != null)
    }

    fun revokeRemote() {
        cache?.clearRemote()
    }

    /** Local removal may name a disconnected computer while a different one is active. */
    fun revokePairing(pairId: RappPairId) {
        cache?.clearRemote { it is RappPin1Requester && it.pairing == pairId }
    }

    val lease: Pin1Lease? get() = cache?.lease

    /** A stale refusal has no authority over a replacement approval. */
    fun invalidate(expected: Pin1Lease?): Pin1Lease? = if (expected == null) null else cache?.clearIfCurrent(expected)

    /** Whether [pin] is the PIN 1 already held for [card], so the card needs no separate VERIFY for it. */
    fun holds(
        pin: Pin1Submission,
        card: AuthenticationCardIdentity,
    ): Boolean {
        val requester = current() ?: return false
        return pin.isHeld && pin.isLive() && cache?.isVerified(pin, card, requester) == true
    }

    /** Whether [card] already refused [pin] in this process; such a PIN is never sent again to it. */
    fun refused(
        pin: Pin1Submission,
        card: AuthenticationCardIdentity? = null,
    ): Boolean = cache?.isRejected(pin, card) == true

    /** Remembers that [card] refused [pin], ending a hold of the same digits on it. */
    fun refuse(
        pin: Pin1Submission,
        card: AuthenticationCardIdentity? = null,
        expected: Pin1Lease? = lease,
    ) {
        if (expected != null) cache?.recordRejected(pin.copyBytes(), card, expected)
    }

    /**
     * Holds [pin], which the card [retention] names has just accepted;
     * false, holding nothing, when the custody changed since [generation].
     */
    fun hold(
        pin: Pin1Submission,
        retention: Pin1Retention,
        generation: Long?,
    ): Boolean {
        val requester = current() ?: return false
        if (!pin.isLive() || (retention.requester != null && retention.requester != requester)) return false
        return cache?.recordVerified(pin.copyBytes(), retention.forRequester(requester), generation) == true
    }

    /** The custody generation an accepted PIN is held under; a clear in between refuses the hold. */
    val generation: Long?
        get() = cache?.generation
}
