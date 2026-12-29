// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * In-memory retention of the Card Access Number (CAN) for the lifetime of
 * the running application process. The CAN, six digits printed on the front
 * of a personal card and needed to establish PACE, is a secret like the
 * PINs: it is held only in a zeroizable [ByteArray] (never an immutable
 * [String]), never written back into an entry field, and zeroized on
 * replacement or drop (`security-review#40` A7; `refineid-android#59`).
 *
 * A CAN the card rejected during PACE is dropped at once and nothing about it
 * is kept: the next entry starts from an empty field.
 */
internal object CanSessionStore {
    private val lock = Any()
    private val mutableAvailability = MutableStateFlow(false)

    /** A prompt can still be waiting for the same tap when access changes. */
    val availability = mutableAvailability.asStateFlow()

    private var rememberedCan: ByteArray? = null
        set(value) {
            field = value
            mutableAvailability.value = value != null
        }

    val hasCan: Boolean
        get() = synchronized(lock) { rememberedCan != null }

    fun remember(canText: CharSequence) {
        var start = 0
        var end = canText.length
        while (start < end && canText[start].isWhitespace()) start += 1
        while (end > start && canText[end - 1].isWhitespace()) end -= 1
        if (end - start != CanSubmission.CAN_DIGITS) return
        val bytes = ByteArray(CanSubmission.CAN_DIGITS)
        for (index in 0 until CanSubmission.CAN_DIGITS) {
            val ch = canText[start + index]
            if (ch !in '0'..'9') {
                bytes.fill(CLEARED_BYTE)
                return
            }
            bytes[index] = ch.code.toByte()
        }
        storeOwned(bytes)
    }

    fun remember(canBytes: ByteArray) {
        if (!CanSubmission.isCompleteBytes(canBytes)) return
        storeOwned(canBytes.copyOf())
    }

    fun remember(submission: CanSubmission) {
        val bytes = submission.copyBytes() ?: return
        if (!CanSubmission.isCompleteBytes(bytes)) {
            bytes.fill(CLEARED_BYTE)
            return
        }
        storeOwned(bytes)
    }

    fun matchesCurrent(submission: CanSubmission): Boolean {
        val candidate = submission.copyBytes() ?: return false
        return try {
            synchronized(lock) {
                val current = rememberedCan
                current != null && current.contentEquals(candidate)
            }
        } finally {
            candidate.fill(CLEARED_BYTE)
        }
    }

    fun canBytes(): ByteArray? = synchronized(lock) { rememberedCan?.copyOf() }

    fun copySubmission(): CanSubmission? = canBytes()?.let(CanSubmission::fromOwnedBytes)

    /** Rejection of a new or superseded document must not evict a different card. */
    fun dropRejected(candidate: ByteArray) {
        synchronized(lock) {
            if (rememberedCan?.contentEquals(candidate) == true) {
                rememberedCan?.fill(CLEARED_BYTE)
                rememberedCan = null
            }
        }
    }

    fun drop() {
        synchronized(lock) {
            rememberedCan?.fill(CLEARED_BYTE)
            rememberedCan = null
        }
    }

    fun clearForTesting() {
        drop()
    }

    private fun storeOwned(bytes: ByteArray) {
        synchronized(lock) {
            rememberedCan?.fill(CLEARED_BYTE)
            rememberedCan = bytes
        }
    }

    private const val CLEARED_BYTE: Byte = 0
}
