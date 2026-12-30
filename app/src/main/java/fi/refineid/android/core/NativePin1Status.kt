// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

internal enum class NativePinReferenceScheme {
    CITIZEN,
    ORGANIZATIONAL,
    ESTONIAN,
}

/** Card-specific limits exported by Core's PinReferenceScheme. */
internal fun NativePinReferenceScheme.pinTryLimit(): PinRetries =
    when (this) {
        NativePinReferenceScheme.CITIZEN,
        NativePinReferenceScheme.ORGANIZATIONAL,
        -> PinRetries.fineidLimit

        NativePinReferenceScheme.ESTONIAN -> PinRetries(ESTONIAN_PIN_TRY_LIMIT)
    }

internal sealed interface NativePin1State {
    data object Verified : NativePin1State

    data class Remaining(
        val attempts: PinRetries,
    ) : NativePin1State

    data object Locked : NativePin1State

    data object NoInformation : NativePin1State

    data object Unrecognized : NativePin1State
}

/**
 * The attempts the card still allows, or null when the card did not say.
 *
 * A PIN 1 the card holds as verified allows its PIN Try Limit: a
 * successful VERIFY sets the try counter to the limit, and every command
 * that lowers the counter also clears the verified flag (FINEID S1 v4.2
 * sections 3.5 and 3.11). A card in a contact reader keeps the flag from
 * one operation to the next, so its status reads verified rather than as
 * a count.
 */
internal fun NativePin1State.attemptsLeft(scheme: NativePinReferenceScheme): PinRetries? =
    when (this) {
        is NativePin1State.Remaining -> attempts.takeIf { it <= scheme.pinTryLimit() }
        NativePin1State.Verified -> scheme.pinTryLimit()
        NativePin1State.Locked -> PinRetries.exhausted
        NativePin1State.NoInformation, NativePin1State.Unrecognized -> null
    }

internal fun NativePin1Preflight.attemptsLeft(): PinRetries? = state.attemptsLeft(referenceScheme)

/** A PIN1 counter belongs to its card profile. Three attempts can be pristine or depleted. */
internal data class Pin1Counter(
    val scheme: NativePinReferenceScheme,
    val retries: PinRetries,
) {
    init {
        require(retries <= scheme.pinTryLimit())
    }

    val pristine get() = retries == scheme.pinTryLimit()
}

internal fun NativePin1State.counter(scheme: NativePinReferenceScheme): Pin1Counter? =
    attemptsLeft(scheme)?.let { Pin1Counter(scheme, it) }

internal fun NativePin1Preflight.counter(): Pin1Counter? = state.counter(referenceScheme)

internal data class NativePin1Preflight(
    val referenceScheme: NativePinReferenceScheme,
    val state: NativePin1State,
    val retryFloorPermits: Boolean,
)

internal enum class NativePin1PreflightFailure {
    CARD_UNAVAILABLE,
    TRANSPORT_ERROR,
    BRIDGE_ERROR,
}

internal sealed interface NativePin1PreflightResult {
    data class Success(
        val preflight: NativePin1Preflight,
    ) : NativePin1PreflightResult

    data class Failure(
        val kind: NativePin1PreflightFailure,
    ) : NativePin1PreflightResult
}

internal object NativePin1PreflightReply {
    fun decode(reply: ByteArray): NativePin1PreflightResult =
        when (val read = PinPreflightReply.decode(reply)) {
            is PinPreflightReply.Success -> {
                NativePin1PreflightResult.Success(
                    NativePin1Preflight(read.scheme, read.state.pin1(), read.permitted),
                )
            }

            PinPreflightReply.Unavailable -> {
                NativePin1PreflightResult.Failure(NativePin1PreflightFailure.CARD_UNAVAILABLE)
            }

            PinPreflightReply.TransportError -> {
                NativePin1PreflightResult.Failure(NativePin1PreflightFailure.TRANSPORT_ERROR)
            }

            PinPreflightReply.BridgeError -> {
                NativePin1PreflightResult.Failure(NativePin1PreflightFailure.BRIDGE_ERROR)
            }
        }
}
