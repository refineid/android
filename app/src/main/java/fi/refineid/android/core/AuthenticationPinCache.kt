// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Process-lifetime PIN1 custody for repeated authentication (credential
 * custody; RAPP v26.12.29 section 11 item 2).
 *
 * A positively verified PIN1 is held only in scrubbed memory, bound to the
 * card that accepted it, and only when that card's PIN 1 counter read
 * pristine before the verification; it never touches storage and is
 * zeroized on replacement, rejection, clear, or a request for another card.
 * A PIN 1 held for one card is never handed out for another: that card
 * simply has no held PIN. A card-rejected PIN1 is remembered as a keyed
 * fingerprint under fresh process-local random material and refused locally
 * thereafter, so a known-bad value can never burn a second card retry. Raw
 * rejected bytes are never kept.
 */
internal class AuthenticationPinCache {
    private data class RejectedPin(
        val card: AuthenticationCardIdentity?,
        val fingerprint: String,
    )

    private val lock = Any()
    private val fingerprintKey = ByteArray(FINGERPRINT_KEY_BYTES).also { SecureRandom().nextBytes(it) }
    private val rejected = HashSet<RejectedPin>()

    private var heldPin: ByteArray? = null
    private var heldFingerprint: String? = null
    private var heldCard: AuthenticationCardIdentity? = null
    private var heldRequester: Pin1Requester? = null
    private var custodyGeneration = 0L
    private var currentLease = Pin1Lease(custodyGeneration)
    val generation: Long get() = synchronized(lock) { custodyGeneration }
    val lease: Pin1Lease get() = synchronized(lock) { currentLease }

    /** Whether [submission] is the PIN 1 held for [card]. */
    fun isVerified(
        submission: Pin1Submission,
        card: AuthenticationCardIdentity,
        requester: Pin1Requester? = null,
    ): Boolean =
        submission.peekBytes { bytes ->
            val live = submission.isLive()
            val fingerprint = fingerprintOf(bytes)
            synchronized(lock) {
                live && heldRequester == requester && heldFingerprint == fingerprint && heldCard == card &&
                    (heldPin != null || submission.isHeld)
            }
        }

    /** Local preparation cannot use a remote requester's approval. */
    val hasPin: Boolean
        get() = synchronized(lock) { heldPin != null && heldRequester == null }

    /** True when a PIN1 is held for [card]. */
    fun holds(card: AuthenticationCardIdentity): Boolean =
        synchronized(lock) { heldPin != null && heldCard == card && heldRequester == null }

    /**
     * The PIN1 held for [card] as a fresh submission, or null when none is
     * held for it. A PIN1 held for another card is destroyed: the card in
     * use is not the one it was verified on. A remote checkout consumes the
     * only held copy. Only a successful live operation can restore it.
     */
    fun take(
        card: AuthenticationCardIdentity,
        requester: Pin1Requester? = null,
        stillAllowed: () -> Boolean = { true },
    ): Pin1Submission? =
        synchronized(lock) {
            if (heldCard != null && heldCard != card) {
                custodyGeneration += 1
                clearHeldLocked()
                return null
            }
            if (heldRequester != requester) return null
            val held = heldPin ?: return null
            val token = currentLease
            val bytes = if (requester == null) held.copyOf() else held.also { heldPin = null }
            Pin1Submission.fromHeldBytes(bytes) { stillAllowed() && synchronized(lock) { currentLease === token } }
        }

    /** Revoke only remote custody when its pairing or card route disappears. */
    fun clearRemote(matches: (Pin1Requester) -> Boolean = { true }) {
        synchronized(lock) {
            val owner = heldRequester ?: return
            if (matches(owner)) {
                custodyGeneration += 1
                clearHeldLocked()
            }
        }
    }

    /**
     * True when these digits were already card-rejected for [card] this
     * process. Rejections are bound to [card] (`security-review#84` A20) so
     * a wrong PIN on one card (or an unidentified organization card) never
     * falsely blocks another card's valid PIN.
     */
    fun isRejected(
        pinBytes: ByteArray,
        card: AuthenticationCardIdentity? = null,
    ): Boolean {
        val fingerprint = fingerprintOf(pinBytes)
        return synchronized(lock) { RejectedPin(card, fingerprint) in rejected }
    }

    /** True when this submission's digits were already card-rejected for [card] this process. */
    fun isRejected(
        submission: Pin1Submission,
        card: AuthenticationCardIdentity? = null,
    ): Boolean = submission.peekBytes { isRejected(it, card) }

    /**
     * Holds PIN1 digits the card named by [retention] accepted, taking
     * ownership of them. False, with the digits zeroed, when custody changed
     * since [expectedGeneration].
     */
    fun recordVerified(
        pinBytes: ByteArray,
        retention: Pin1Retention,
        expectedGeneration: Long? = null,
    ): Boolean {
        val fingerprint = fingerprintOf(pinBytes)
        synchronized(lock) {
            if ((expectedGeneration != null && expectedGeneration != custodyGeneration) ||
                (retention.lease != null && currentLease !== retention.lease)
            ) {
                pinBytes.fill(CLEARED_BYTE)
                return false
            }
            clearHeldLocked()
            heldPin = pinBytes
            heldFingerprint = fingerprint
            heldCard = retention.card
            heldRequester = retention.requester
            rejected.remove(RejectedPin(retention.card, fingerprint))
            return true
        }
    }

    /** Remember PIN1 digits that [card] rejected, taking ownership of them. */
    fun recordRejected(
        pinBytes: ByteArray,
        card: AuthenticationCardIdentity? = null,
        expectedLease: Pin1Lease? = null,
    ) {
        val fingerprint = fingerprintOf(pinBytes)
        pinBytes.fill(CLEARED_BYTE)
        synchronized(lock) {
            if (expectedLease != null && currentLease !== expectedLease) return
            rejected.add(RejectedPin(card, fingerprint))
            if (heldFingerprint == fingerprint && (card == null || heldCard == card)) {
                clearHeldLocked()
            }
        }
    }

    /** Replacing a PIN within a single reader generation also replaces its lease. */
    fun clearIfCurrent(expected: Pin1Lease): Pin1Lease? =
        synchronized(lock) {
            if (currentLease !== expected) return null
            custodyGeneration += 1
            clearHeldLocked()
            currentLease
        }

    fun clear() {
        synchronized(lock) {
            custodyGeneration += 1
            clearHeldLocked()
        }
    }

    private fun clearHeldLocked() {
        heldPin?.fill(CLEARED_BYTE)
        heldPin = null
        heldFingerprint = null
        heldCard = null
        heldRequester = null
        currentLease = Pin1Lease(custodyGeneration)
    }

    private fun fingerprintOf(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance(DIGEST_NAME)
        digest.update(fingerprintKey)
        digest.update(bytes)
        return digest.digest().joinToString(separator = "") { byte ->
            (byte.toInt() and UNSIGNED_BYTE_MASK).toString(HEX_RADIX).padStart(HEX_WIDTH, '0')
        }
    }

    private companion object {
        const val FINGERPRINT_KEY_BYTES = 32
        const val DIGEST_NAME = "SHA-256"
        const val UNSIGNED_BYTE_MASK = 0xFF
        const val HEX_RADIX = 16
        const val HEX_WIDTH = 2
        const val CLEARED_BYTE: Byte = 0
    }
}

/** Identity of one cache state. Equal generation numbers alone cannot authorize a late result. */
internal class Pin1Lease(
    val generation: Long,
)
