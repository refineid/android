// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.CardManagementFailure
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.NativeCertificateReadFailure
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.pinTryLimit
import uniffi.refineid_rapp.RappSigningAvailability
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** A public qualified leaf or first-use evidence. No retry count leaves the card owner. */
internal class RappSigningEvidence private constructor(
    val availability: RappSigningAvailability,
    val qualified: ByteArray? = null,
    val interrupted: Boolean = false,
    val deferredProfile: NativePinReferenceScheme? = null,
    val rejectedLeaf: Boolean = false,
) {
    companion object {
        private const val CONTENT_COMMITMENT = 1

        /** RAPP v26.12.29 section 8.4. Registration checks the credential without reading its file. */
        fun forPriming(
            profile: NativePinReferenceScheme,
            result: CardManagementResult<CredentialHealth>,
        ): RappSigningEvidence {
            if (profile == NativePinReferenceScheme.ORGANIZATIONAL) return unavailable()
            if (result is CardManagementResult.Success && result.value.scheme != profile) return unavailable()
            restriction(result)?.let { return it }
            return RappSigningEvidence(RappSigningAvailability.ON_DEMAND, deferredProfile = profile)
        }

        private fun restriction(result: CardManagementResult<CredentialHealth>): RappSigningEvidence? {
            if (result is CardManagementResult.Failure &&
                result.kind in setOf(CardManagementFailure.TRANSPORT_ERROR, CardManagementFailure.CARD_UNAVAILABLE)
            ) {
                return interrupted()
            }
            val health = (result as? CardManagementResult.Success)?.value
            val unavailable = unavailable()
            if (health == null || health.activationNeeds.any || !health.pin2ChangeKnown) return unavailable
            if (health.scheme == NativePinReferenceScheme.CITIZEN &&
                health.activationScheme == CardManagementScheme.UNKNOWN
            ) {
                return unavailable
            }
            val remaining = (health.pin2State as? NativePin2State.Remaining)?.attempts ?: return unavailable
            if (!remaining.canRetry(health.scheme.pinTryLimit())) return unavailable
            if (health.pin2RequiresChangeBeforeSigning) {
                return initialChange()
            }
            return null
        }

        fun read(
            result: CardManagementResult<CredentialHealth>,
            readLeaf: () -> NativeCertificateReadResult<NativeQualifiedCertificate>,
        ): RappSigningEvidence {
            restriction(result)?.let { return it }
            val read = readLeaf()
            if (read is NativeCertificateReadResult.Failure) {
                return when (read.kind) {
                    NativeCertificateReadFailure.TRANSPORT_ERROR,
                    NativeCertificateReadFailure.CARD_UNAVAILABLE,
                    -> interrupted()

                    NativeCertificateReadFailure.REJECTED,
                    NativeCertificateReadFailure.INVALID_CERTIFICATE,
                    -> rejectedLeaf()

                    else -> unavailable()
                }
            }
            val leaf = (read as NativeCertificateReadResult.Success).certificate
            val der = leaf.use { it.copyDer() }
            if (assess(der) != RappSigningAvailability.AVAILABLE) return rejectedLeaf()
            return RappSigningEvidence(RappSigningAvailability.AVAILABLE, der)
        }

        private fun initialChange() = RappSigningEvidence(RappSigningAvailability.PIN2_CHANGE_REQUIRED)

        fun rejectedLeaf() = RappSigningEvidence(RappSigningAvailability.UNAVAILABLE, rejectedLeaf = true)

        fun interrupted() = RappSigningEvidence(RappSigningAvailability.UNAVAILABLE, interrupted = true)

        fun restriction(failure: RappCardFailure): RappSigningEvidence? =
            when (failure) {
                RappCardFailure.PIN2_CHANGE_REQUIRED -> initialChange()
                RappCardFailure.PIN2_BLOCKED, RappCardFailure.RETRY_FLOOR -> unavailable()
                else -> null
            }

        fun unavailable(): RappSigningEvidence = RappSigningEvidence(RappSigningAvailability.UNAVAILABLE)

        fun assess(der: ByteArray?): RappSigningAvailability {
            if (der == null) return RappSigningAvailability.UNAVAILABLE
            return try {
                val certificate =
                    CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
                if (!certificate.encoded.contentEquals(der)) return RappSigningAvailability.UNAVAILABLE
                certificate.checkValidity()
                if (certificate.keyUsage?.getOrNull(CONTENT_COMMITMENT) == true) {
                    RappSigningAvailability.AVAILABLE
                } else {
                    RappSigningAvailability.UNAVAILABLE
                }
            } catch (_: CertificateException) {
                RappSigningAvailability.UNAVAILABLE
            }
        }
    }
}
