// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** Consumer-neutral boundary over one retained, locally verified card session. */
internal interface AuthenticationCardService {
    /** True only for a currently connected card, never just a registered certificate. */
    val hasLiveCard: Boolean
        get() = false

    /** Pin a preflight to the reader insertion or NFC discovery observed before its first read. */
    fun capturePresence(): () -> Boolean = { hasLiveCard }

    val requiresLocalPin: Boolean
        get() = true

    /**
     * Consumes PIN1; the default refuses services without local verification.
     * Naming [expectedGeneration] verifies only on that ready card session and
     * never waits or prompts for another card.
     */
    fun verifyAuthenticationPin(
        pin1: Pin1Submission,
        expectedGeneration: Int? = null,
    ): Pin1Verification {
        pin1.close()
        return Pin1Verification(Pin1VerificationResult.CARD_UNAVAILABLE)
    }

    fun requestAuthenticationCertificate(onResult: (NativeAuthenticationCertificate?) -> Unit)

    /** PIN 1 attempts the card allows, read without a VERIFY; null when no card answers or it does not say. */
    fun requestPin1AttemptsLeft(onResult: (PinRetries?) -> Unit) = onResult(null)

    /** Scheme and state of the same preflight, for scheme-specific retention. */
    fun requestPin1Preflight(onResult: (NativePin1Preflight?) -> Unit) = onResult(null)

    fun signAuthenticationMessage(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        message: ByteArray,
    ): AuthenticationSignResult

    /** Native code checks the live leaf, activation and use-specific retry floor. */
    fun signWebEid(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        boundDigest: ByteArray,
        isLive: () -> Boolean,
    ): AuthenticationSignResult {
        pin1.close()
        return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
    }

    fun signAuthenticationDigest(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        digest: ByteArray,
    ): AuthenticationSignResult
}
