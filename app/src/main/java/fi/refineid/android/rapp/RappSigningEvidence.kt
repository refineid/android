// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NativeQualifiedCertificate
import uniffi.refineid_rapp.RappSigningAvailability
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/** A public qualified leaf or first-use evidence. No retry count leaves the card owner. */
internal class RappSigningEvidence private constructor(
    val availability: RappSigningAvailability,
    val qualified: ByteArray? = null,
) {
    companion object {
        private const val CONTENT_COMMITMENT = 1

        fun read(
            result: CardManagementResult<CredentialHealth>,
            readLeaf: () -> NativeCertificateReadResult<NativeQualifiedCertificate>,
        ): RappSigningEvidence {
            val health = (result as? CardManagementResult.Success)?.value
            val unavailable = unavailable()
            if (health == null || health.activationNeeds.any || !health.pin2ChangeKnown) return unavailable
            if (health.scheme == NativePinReferenceScheme.CITIZEN &&
                health.activationScheme == CardManagementScheme.UNKNOWN
            ) {
                return unavailable
            }
            if (health.pin2RequiresChangeBeforeSigning) {
                return RappSigningEvidence(RappSigningAvailability.PIN2_CHANGE_REQUIRED)
            }
            val remaining = (health.pin2State as? NativePin2State.Remaining)?.attempts ?: return unavailable
            if (remaining < RappCardAnswer.MINIMUM_REMAINING_ATTEMPTS) return unavailable
            val leaf = (readLeaf() as? NativeCertificateReadResult.Success)?.certificate ?: return unavailable
            val der = leaf.use { it.copyDer() }
            val availability = assess(der)
            return RappSigningEvidence(availability, der.takeIf { availability == RappSigningAvailability.AVAILABLE })
        }

        fun unavailable(): RappSigningEvidence = RappSigningEvidence(RappSigningAvailability.UNAVAILABLE)

        fun assess(der: ByteArray?): RappSigningAvailability {
            if (der == null) return RappSigningAvailability.UNAVAILABLE
            return try {
                val certificate =
                    CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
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
