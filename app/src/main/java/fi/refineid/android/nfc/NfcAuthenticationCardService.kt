// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import android.nfc.tech.IsoDep
import android.os.Handler
import android.os.Looper
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.AuthenticationSigningInputMode
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativePin1Preflight
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.WebEidCommandGuard
import fi.refineid.android.core.readOnOwnerThread
import fi.refineid.android.usb.awaitPreservingInterrupt
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException

/**
 * The browser-facing card service over one holder-opened contactless
 * session. Certificate copies and signatures run on the session's
 * worker thread; a lost card is reported back to the controller so the
 * published snapshot returns to waiting.
 */
internal class NfcAuthenticationCardService(
    private val presence: NfcPinPresence<IsoDep>,
    private val probeExecutor: ExecutorService,
    private val mainHandler: Handler,
    private val isReady: () -> Boolean,
    private val currentGeneration: () -> Int,
    private val activeSession: () -> ContactlessCardSession?,
    private val onCardLost: (Int) -> Unit,
    private val cachedCertificate: () -> NativeAuthenticationCertificate? = { null },
    private val awaitReady: suspend () -> Boolean = { false },
) : AuthenticationCardService {
    override fun capturePresence(): () -> Boolean {
        val generation = currentGeneration()
        val handle = presence.captureDiscovery()
        return { generation == currentGeneration() && isReady() && handle() }
    }

    override val hasLiveCard: Boolean get() = isReady() && presence.live()

    private fun usable(pin: Pin1Submission): Boolean = pin.isLive() && (!pin.isHeld || hasLiveCard)

    /** Copies the public leaf while preserving session thread confinement. */
    override fun requestAuthenticationCertificate(onResult: (NativeAuthenticationCertificate?) -> Unit) {
        val generation = currentGeneration()
        readOnOwnerThread(probeExecutor, mainHandler, {
            generation == currentGeneration()
        }, activeSession, NativeAuthenticationCertificate::close, onResult) {
            it?.copyAuthenticationCertificate() ?: cachedCertificate()
        }
    }

    override fun requestPin1Preflight(onResult: (NativePin1Preflight?) -> Unit) {
        val generation = currentGeneration()
        readOnOwnerThread(probeExecutor, mainHandler, {
            generation == currentGeneration()
        }, activeSession, {}, onResult) { it?.pin1Preflight() }
    }

    override fun requestPin1AttemptsLeft(onResult: (PinRetries?) -> Unit) {
        val generation = currentGeneration()
        readOnOwnerThread(probeExecutor, mainHandler, {
            generation == currentGeneration()
        }, activeSession, {}, onResult) { it?.pin1AttemptsLeft() }
    }

    override fun verifyAuthenticationPin(
        pin1: Pin1Submission,
        expectedGeneration: Int?,
    ): fi.refineid.android.core.Pin1Verification {
        val blocked = Looper.myLooper() == Looper.getMainLooper() || !usable(pin1)
        if (blocked || (expectedGeneration == null && !isReady() && !kotlinx.coroutines.runBlocking { awaitReady() })) {
            pin1.close()
            return fi.refineid.android.core.Pin1Verification(
                fi.refineid.android.core.Pin1VerificationResult.CARD_UNAVAILABLE,
            )
        }
        val generation = expectedGeneration ?: currentGeneration()
        val isCurrent = { generation == currentGeneration() && isReady() && usable(pin1) }
        return fi.refineid.android.core.verifyQueuedPin1(
            pin1,
            probeExecutor,
            { isReady() },
            { currentGeneration() },
            generation,
        ) { submission ->
            val session = activeSession() ?: return@verifyQueuedPin1 null
            val keepsField = session.keepsFieldAfterVerify
            if (!isCurrent() || !presence.begin(session.tag, keepsField)) return@verifyQueuedPin1 null
            val verification = session.verifyAuthenticationPin(submission, isCurrent)
            presence.live()
            val result = verification.result
            val isLost =
                result == fi.refineid.android.core.Pin1VerificationResult.CARD_UNAVAILABLE ||
                    result == fi.refineid.android.core.Pin1VerificationResult.TRANSPORT_ERROR ||
                    result == fi.refineid.android.core.Pin1VerificationResult.BRIDGE_ERROR
            // Superseded work leaves the session to whoever superseded it.
            if (isLost && generation == currentGeneration()) {
                onCardLost(generation)
            }
            verification
        }
    }

    /** Blocks a browser crypto worker while one card operation runs on the NFC owner thread. */
    override fun signAuthenticationMessage(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        message: ByteArray,
    ): AuthenticationSignResult =
        signAuthenticationInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.MESSAGE,
            pin1 = pin1,
            input = message,
        )

    override fun signAuthenticationDigest(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        digest: ByteArray,
    ): AuthenticationSignResult =
        signAuthenticationInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.PREHASHED,
            pin1 = pin1,
            input = digest,
        )

    override fun signWebEid(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        boundDigest: ByteArray,
        isLive: () -> Boolean,
    ): AuthenticationSignResult =
        signAuthenticationInput(
            algorithm = algorithm,
            inputMode = AuthenticationSigningInputMode.WEB_EID,
            pin1 = pin1,
            input = boundDigest,
            isLive = isLive,
        )

    private fun signAuthenticationInput(
        algorithm: AuthenticationSigningAlgorithm,
        inputMode: AuthenticationSigningInputMode,
        pin1: Pin1Submission,
        input: ByteArray,
        isLive: () -> Boolean = { true },
    ): AuthenticationSignResult {
        if (Looper.myLooper() == Looper.getMainLooper() || !usable(pin1)) {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
        }
        if (!isReady() &&
            (inputMode == AuthenticationSigningInputMode.WEB_EID || !kotlinx.coroutines.runBlocking { awaitReady() })
        ) {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
        }
        val generation = currentGeneration()
        val completion = CompletableFuture<AuthenticationSignResult>()
        try {
            probeExecutor.execute {
                var attempted = false
                val result =
                    try {
                        val session = activeSession()
                        val current = { generation == currentGeneration() && isLive() && usable(pin1) }
                        val keepsField = session?.hasHeldChannel == true
                        if (session == null || !current() || !presence.begin(session.tag, keepsField)) {
                            pin1.close()
                            AuthenticationSignResult.Failure(
                                AuthenticationSignFailure.CARD_UNAVAILABLE,
                            )
                        } else {
                            attempted = true
                            val watch = if (keepsField) presence.captureWatch() else null
                            val signed =
                                WebEidCommandGuard.during(inputMode, current, pin1) {
                                    session.authenticateAndSignInput(
                                        algorithm = algorithm,
                                        inputMode = inputMode,
                                        pin1 = pin1,
                                        input = input,
                                    )
                                }
                            if (signed is AuthenticationSignResult.Success) {
                                AuthenticationSignResult.Success(signed.signature, watch)
                            } else {
                                signed
                            }
                        }
                    } catch (_: RuntimeException) {
                        pin1.close()
                        AuthenticationSignResult.Failure(AuthenticationSignFailure.BRIDGE_ERROR)
                    }
                presence.live()
                val isCardLost =
                    result is AuthenticationSignResult.Failure &&
                        when (result.kind) {
                            AuthenticationSignFailure.WRONG_PIN,
                            AuthenticationSignFailure.PIN_LOCKED,
                            AuthenticationSignFailure.LOCAL_VERIFICATION_FAILED,
                            AuthenticationSignFailure.KEY_PROFILE_MISMATCH,
                            -> false

                            else -> true
                        }
                if (attempted && isCardLost) {
                    onCardLost(generation)
                }
                completion.complete(result)
            }
        } catch (_: RejectedExecutionException) {
            pin1.close()
            return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)
        }
        return completion.awaitPreservingInterrupt()
    }
}
