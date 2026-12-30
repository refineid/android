// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

internal sealed interface NativePin2State {
    data object Verified : NativePin2State

    data class Remaining(
        val attempts: PinRetries,
    ) : NativePin2State

    data object Locked : NativePin2State

    data object NoInformation : NativePin2State

    data object Unrecognized : NativePin2State
}

internal fun NativePin2State.attemptsLeft(scheme: NativePinReferenceScheme): PinRetries? =
    when (this) {
        is NativePin2State.Remaining -> attempts.takeIf { it <= scheme.pinTryLimit() }
        NativePin2State.Verified -> scheme.pinTryLimit()
        NativePin2State.Locked -> PinRetries.exhausted
        NativePin2State.NoInformation, NativePin2State.Unrecognized -> null
    }

internal data class NativePin2Preflight(
    val referenceScheme: NativePinReferenceScheme,
    val state: NativePin2State,
    val retryFloorPermits: Boolean,
)

internal enum class NativePin2PreflightFailure {
    CARD_UNAVAILABLE,
    TRANSPORT_ERROR,
    BRIDGE_ERROR,
}

internal sealed interface NativePin2PreflightResult {
    data class Success(
        val preflight: NativePin2Preflight,
    ) : NativePin2PreflightResult

    data class Failure(
        val kind: NativePin2PreflightFailure,
    ) : NativePin2PreflightResult
}

internal object NativePin2PreflightReply {
    fun decode(reply: ByteArray): NativePin2PreflightResult =
        when (val read = PinPreflightReply.decode(reply)) {
            is PinPreflightReply.Success -> {
                NativePin2PreflightResult.Success(
                    NativePin2Preflight(read.scheme, read.state.pin2(), read.permitted),
                )
            }

            PinPreflightReply.Unavailable -> {
                NativePin2PreflightResult.Failure(NativePin2PreflightFailure.CARD_UNAVAILABLE)
            }

            PinPreflightReply.TransportError -> {
                NativePin2PreflightResult.Failure(NativePin2PreflightFailure.TRANSPORT_ERROR)
            }

            PinPreflightReply.BridgeError -> {
                NativePin2PreflightResult.Failure(NativePin2PreflightFailure.BRIDGE_ERROR)
            }
        }
}
