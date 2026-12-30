// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import fi.refineid.android.core.ActivationReport
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.AuthenticationSigningInputMode
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CardManagementSessionOps
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePin2PreflightResult
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin1VerificationResult
import fi.refineid.android.core.Pin2Submission
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.QualifiedCardSessionOps
import fi.refineid.android.core.QualifiedSignResult
import fi.refineid.android.core.QualifiedSigningAlgorithm
import fi.refineid.android.core.QualifiedSigningInputMode
import fi.refineid.android.nfc.NfcOperationProgress.Work

/** Observe each queued service call once, leaving the session and all its inputs with the reader worker. */
internal class MeteredCardSession(
    private val session: ContactlessCardSession,
    private val progress: NfcOperationProgress,
) : ContactlessCardSession by session {
    override fun pin1AttemptsLeft(): PinRetries? =
        progress.observe(Work.PROBE, {
            it != null
        }) { session.pin1AttemptsLeft() }

    override fun verifyAuthenticationPin(
        pin1: Pin1Submission,
        isCurrent: () -> Boolean,
    ) = progress.observe(Work.SESSION, { it.result == Pin1VerificationResult.VERIFIED }) {
        session.verifyAuthenticationPin(pin1, isCurrent)
    }

    override fun authenticateAndSignInput(
        algorithm: AuthenticationSigningAlgorithm,
        inputMode: AuthenticationSigningInputMode,
        pin1: Pin1Submission,
        input: ByteArray,
    ) = progress.observe(Work.SESSION, { it is AuthenticationSignResult.Success }) {
        session.authenticateAndSignInput(algorithm, inputMode, pin1, input)
    }
}

/** Shared by built-in NFC and the contactless slot of a USB reader. */
internal class MeteredSessionOps<T>(
    private val session: T,
    private val progress: NfcOperationProgress,
) : QualifiedCardSessionOps,
    CardManagementSessionOps where T : QualifiedCardSessionOps, T : CardManagementSessionOps {
    override fun readQualifiedCertificate() =
        progress.observe(Work.SESSION, { it is NativeCertificateReadResult.Success }) {
            session.readQualifiedCertificate()
        }

    override fun probePin2Status() =
        progress.observe(Work.SESSION, { it is NativePin2PreflightResult.Success }) {
            session.probePin2Status()
        }

    override fun qualifiedSignInput(
        algorithm: QualifiedSigningAlgorithm,
        inputMode: QualifiedSigningInputMode,
        pin2: Pin2Submission,
        input: ByteArray,
        expectedCertificate: NativeQualifiedCertificate,
    ) = progress.observe(Work.SESSION, { it is QualifiedSignResult.Success }) {
        session.qualifiedSignInput(algorithm, inputMode, pin2, input, expectedCertificate)
    }

    override fun probeCredentialHealth(readPinLengths: Boolean) =
        progress.observe(Work.SESSION, { it is CardManagementResult.Success }) {
            session.probeCredentialHealth(readPinLengths)
        }

    override fun changePin1(
        currentPin: ByteArray,
        newPin: ByteArray,
    ) = progress.observe(Work.SESSION, ::editSucceeded) { session.changePin1(currentPin, newPin) }

    override fun changePin2(
        currentPin: ByteArray,
        newPin: ByteArray,
    ) = progress.observe(Work.SESSION, ::editSucceeded) { session.changePin2(currentPin, newPin) }

    override fun unblockPin1(
        puk: ByteArray,
        newPin: ByteArray,
    ) = progress.observe(Work.SESSION, ::editSucceeded) { session.unblockPin1(puk, newPin) }

    override fun unblockPin2(
        puk: ByteArray,
        newPin: ByteArray,
    ) = progress.observe(Work.SESSION, ::editSucceeded) { session.unblockPin2(puk, newPin) }

    override fun activateCard(
        scheme: CardManagementScheme,
        code: ByteArray,
        newPin1: ByteArray?,
        newPin2: ByteArray?,
    ) = progress.observe(Work.SESSION, { activationSucceeded(it, newPin1 != null, newPin2 != null) }) {
        session.activateCard(scheme, code, newPin1, newPin2)
    }
}

internal fun editSucceeded(result: CardManagementResult<ManageOutcome>): Boolean =
    result is CardManagementResult.Success && result.value == ManageOutcome.Succeeded

internal fun activationSucceeded(
    result: CardManagementResult<ActivationReport>,
    requestedPin1: Boolean,
    requestedPin2: Boolean,
): Boolean {
    if (result !is CardManagementResult.Success) return false
    val pin1Ok = !requestedPin1 || result.value.pin1Outcome == ManageOutcome.Succeeded
    val pin2Ok = !requestedPin2 || result.value.pin2Outcome == ManageOutcome.Succeeded
    return (requestedPin1 || requestedPin2) && pin1Ok && pin2Ok
}
