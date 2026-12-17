// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/**
 * One manually entered card access number, exactly six digits as
 * printed on the card face (FINEID S4-2). Ownership transfers to at
 * most one holder; every path zeroizes the digits.
 */
internal class CanSubmission private constructor(
    private var ownedBytes: ByteArray?,
) : AutoCloseable {
    /** Transfer the owned digits; the receiver zeroizes them. */
    fun transfer(): ByteArray =
        synchronized(this) {
            checkNotNull(ownedBytes) {
                "CAN submission is no longer available"
            }.also {
                ownedBytes = null
            }
        }

    /** Returns a fresh byte copy of the CAN without creating an immutable String; caller zeroizes. */
    fun copyBytes(): ByteArray? =
        synchronized(this) {
            ownedBytes?.copyOf()
        }

    fun copy(): CanSubmission =
        synchronized(this) {
            CanSubmission(checkNotNull(ownedBytes) { "CAN submission is no longer available" }.copyOf())
        }

    override fun close() {
        synchronized(this) {
            ownedBytes?.fill(0)
            ownedBytes = null
        }
    }

    override fun toString(): String = "CanSubmission([redacted])"

    companion object {
        const val CAN_DIGITS = 6

        fun acceptsEntry(input: CharSequence): Boolean = input.length <= CAN_DIGITS && input.all { it in '0'..'9' }

        fun isComplete(input: CharSequence): Boolean = input.length == CAN_DIGITS && acceptsEntry(input)

        fun isCompleteBytes(bytes: ByteArray): Boolean =
            bytes.size == CAN_DIGITS && bytes.all { byte -> byte in '0'.code.toByte()..'9'.code.toByte() }

        fun fromOwnedBytes(bytes: ByteArray): CanSubmission {
            if (!isCompleteBytes(bytes)) {
                bytes.fill(0)
                throw IllegalArgumentException("CAN has an invalid shape")
            }
            return CanSubmission(bytes)
        }

        fun from(input: CharSequence): CanSubmission {
            require(isComplete(input)) {
                "CAN has an invalid shape"
            }
            val bytes = ByteArray(input.length)
            for (index in input.indices) {
                bytes[index] = input[index].code.toByte()
            }
            return CanSubmission(bytes)
        }
    }
}
