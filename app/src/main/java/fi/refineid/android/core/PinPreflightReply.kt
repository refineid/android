// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** ISO 7816-4 SW 63Cx is the only state carrying a retry counter.
 * The card-management and preflight JNI reply tags are distinct.
 */
internal sealed interface PinReading {
    data object Verified : PinReading

    data class Remaining(
        val attempts: PinRetries,
    ) : PinReading

    data object Locked : PinReading

    data object NoInformation : PinReading

    data object Unrecognized : PinReading

    fun pin1(): NativePin1State =
        when (this) {
            Verified -> NativePin1State.Verified
            is Remaining -> NativePin1State.Remaining(attempts)
            Locked -> NativePin1State.Locked
            NoInformation -> NativePin1State.NoInformation
            Unrecognized -> NativePin1State.Unrecognized
        }

    fun pin2(): NativePin2State =
        when (this) {
            Verified -> NativePin2State.Verified
            is Remaining -> NativePin2State.Remaining(attempts)
            Locked -> NativePin2State.Locked
            NoInformation -> NativePin2State.NoInformation
            Unrecognized -> NativePin2State.Unrecognized
        }

    fun permitsPreflight(scheme: NativePinReferenceScheme): Boolean =
        when (this) {
            Verified, Locked -> true
            is Remaining -> attempts.matchesFloor(scheme)
            NoInformation, Unrecognized -> false
        }

    companion object {
        const val NO_RETRY_COUNT = 0xFF

        fun health(
            state: Int,
            counter: Int,
        ): PinReading? =
            when (state) {
                NativeCardManagementWire.PIN_STATE_VERIFIED -> Verified.takeIf { counter == NO_RETRY_COUNT }
                NativeCardManagementWire.PIN_STATE_REMAINING -> PinRetries.fromCounter(counter)?.let(::Remaining)
                NativeCardManagementWire.PIN_STATE_LOCKED -> Locked.takeIf { counter == 0 }
                NativeCardManagementWire.PIN_STATE_NO_INFO -> NoInformation.takeIf { counter == NO_RETRY_COUNT }
                NativeCardManagementWire.PIN_STATE_UNRECOGNISED -> Unrecognized.takeIf { counter == NO_RETRY_COUNT }
                else -> null
            }
    }
}

/** PIN 1 and PIN 2 share a preflight vocabulary. Validate Core's policy bit before exposing a result. */
internal sealed interface PinPreflightReply {
    data object Unavailable : PinPreflightReply

    data object TransportError : PinPreflightReply

    data object BridgeError : PinPreflightReply

    data class Success(
        val scheme: NativePinReferenceScheme,
        val state: PinReading,
        val permitted: Boolean,
    ) : PinPreflightReply

    companion object {
        fun decode(reply: ByteArray): PinPreflightReply =
            try {
                when (reply.size) {
                    FAILURE_REPLY_LENGTH -> {
                        when (reply.single().toInt()) {
                            PREFLIGHT_CARD_UNAVAILABLE -> Unavailable
                            PREFLIGHT_TRANSPORT_ERROR -> TransportError
                            else -> BridgeError
                        }
                    }

                    SUCCESS_REPLY_LENGTH -> {
                        decodeSuccess(reply) ?: BridgeError
                    }

                    else -> {
                        BridgeError
                    }
                }
            } finally {
                reply.fill(0)
            }

        private fun decodeSuccess(reply: ByteArray): Success? {
            if (reply[TAG_OFFSET].toInt() != PREFLIGHT_SUCCEEDED) return null
            val scheme =
                when (reply[SCHEME_OFFSET].toInt()) {
                    PIN_REFERENCE_CITIZEN -> NativePinReferenceScheme.CITIZEN
                    PIN_REFERENCE_ORGANIZATIONAL -> NativePinReferenceScheme.ORGANIZATIONAL
                    PIN_REFERENCE_ESTONIAN -> NativePinReferenceScheme.ESTONIAN
                    else -> return null
                }
            val state = reading(reply[STATE_OFFSET].toInt(), reply[RETRY_COUNT_OFFSET].toUByte().toInt()) ?: return null
            val permitted = state.permitsPreflight(scheme)
            val policy = if (permitted) POLICY_PERMITTED else POLICY_REFUSED
            if (reply[POLICY_OFFSET].toInt() != policy) return null
            return Success(scheme, state, permitted)
        }

        private fun reading(
            tag: Int,
            counter: Int,
        ): PinReading? {
            if (tag == STATE_REMAINING) return PinRetries.fromCounter(counter)?.let(PinReading::Remaining)
            if (counter != PinReading.NO_RETRY_COUNT) return null
            return when (tag) {
                STATE_VERIFIED -> PinReading.Verified
                STATE_LOCKED -> PinReading.Locked
                STATE_NO_INFORMATION -> PinReading.NoInformation
                STATE_UNRECOGNIZED -> PinReading.Unrecognized
                else -> null
            }
        }

        private const val PREFLIGHT_SUCCEEDED = 1
        private const val PREFLIGHT_CARD_UNAVAILABLE = 2
        private const val PREFLIGHT_TRANSPORT_ERROR = 3

        private const val PIN_REFERENCE_CITIZEN = 0
        private const val PIN_REFERENCE_ORGANIZATIONAL = 1
        private const val PIN_REFERENCE_ESTONIAN = 2

        private const val STATE_VERIFIED = 0
        private const val STATE_REMAINING = 1
        private const val STATE_LOCKED = 2
        private const val STATE_NO_INFORMATION = 3
        private const val STATE_UNRECOGNIZED = 4

        private const val POLICY_REFUSED = 0
        private const val POLICY_PERMITTED = 1

        private const val TAG_OFFSET = 0
        private const val SCHEME_OFFSET = 1
        private const val STATE_OFFSET = 2
        private const val RETRY_COUNT_OFFSET = 3
        private const val POLICY_OFFSET = 4

        private const val FAILURE_REPLY_LENGTH = 1
        private const val SUCCESS_REPLY_LENGTH = 5
    }
}
