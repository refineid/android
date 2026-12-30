// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class QualifiedSignatureVerifierTest {
    @Test
    fun verifiesRsaSha384AndRejectsDifferentContent() {
        val keyPair =
            KeyPairGenerator
                .getInstance(RSA_KEY_ALGORITHM)
                .apply { initialize(RSA_3072_KEY_LENGTH_BITS) }
                .generateKeyPair()
        val signature =
            sign(
                keyPair = keyPair,
                algorithm = QualifiedSigningAlgorithm.RSA_PKCS1_SHA384,
                content = SIGNED_ATTRIBUTES,
            )

        assertTrue(
            QualifiedSignatureVerifier.verify(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.RSA_PKCS1_SHA384,
                content = SIGNED_ATTRIBUTES,
                signature = signature,
            ),
        )
        assertFalse(
            QualifiedSignatureVerifier.verify(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.RSA_PKCS1_SHA384,
                content = DIFFERENT_ATTRIBUTES,
                signature = signature,
            ),
        )
    }

    @Test
    fun verifiesP384Sha384FromTheRawCardShape() {
        val keyPair =
            KeyPairGenerator
                .getInstance(EC_KEY_ALGORITHM)
                .apply { initialize(ECGenParameterSpec(P384_CURVE_NAME)) }
                .generateKeyPair()
        val rawSignature =
            sign(
                keyPair = keyPair,
                algorithm = QualifiedSigningAlgorithm.ECDSA_P384_SHA384,
                content = SIGNED_ATTRIBUTES,
            )

        assertTrue(
            QualifiedSignatureVerifier.verify(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.ECDSA_P384_SHA384,
                content = SIGNED_ATTRIBUTES,
                signature = rawSignature,
            ),
        )
        rawSignature[FIRST_SIGNATURE_BYTE_OFFSET] =
            (
                rawSignature[FIRST_SIGNATURE_BYTE_OFFSET].toInt() xor
                    SINGLE_BIT_CORRUPTION_MASK
            ).toByte()
        assertFalse(
            QualifiedSignatureVerifier.verify(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.ECDSA_P384_SHA384,
                content = SIGNED_ATTRIBUTES,
                signature = rawSignature,
            ),
        )
    }

    @Test
    fun verifiesPrehashedRsaSha384AndRejectsDifferentDigest() {
        val keyPair =
            KeyPairGenerator
                .getInstance(RSA_KEY_ALGORITHM)
                .apply { initialize(RSA_3072_KEY_LENGTH_BITS) }
                .generateKeyPair()
        val digest =
            java.security.MessageDigest
                .getInstance("SHA-384")
                .digest(SIGNED_ATTRIBUTES)
        val signature =
            sign(
                keyPair = keyPair,
                algorithm = QualifiedSigningAlgorithm.RSA_PKCS1_SHA384,
                content = SIGNED_ATTRIBUTES,
            )

        assertTrue(
            QualifiedSignatureVerifier.verifyPrehashed(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.RSA_PKCS1_SHA384,
                digest = digest,
                signature = signature,
            ),
        )
        val differentDigest =
            java.security.MessageDigest
                .getInstance("SHA-384")
                .digest(DIFFERENT_ATTRIBUTES)
        assertFalse(
            QualifiedSignatureVerifier.verifyPrehashed(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.RSA_PKCS1_SHA384,
                digest = differentDigest,
                signature = signature,
            ),
        )
    }

    @Test
    fun verifiesPrehashedP384Sha384FromTheRawCardShape() {
        val keyPair =
            KeyPairGenerator
                .getInstance(EC_KEY_ALGORITHM)
                .apply { initialize(ECGenParameterSpec(P384_CURVE_NAME)) }
                .generateKeyPair()
        val digest =
            java.security.MessageDigest
                .getInstance("SHA-384")
                .digest(SIGNED_ATTRIBUTES)
        val rawSignature =
            sign(
                keyPair = keyPair,
                algorithm = QualifiedSigningAlgorithm.ECDSA_P384_SHA384,
                content = SIGNED_ATTRIBUTES,
            )

        assertTrue(
            QualifiedSignatureVerifier.verifyPrehashed(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.ECDSA_P384_SHA384,
                digest = digest,
                signature = rawSignature,
            ),
        )
        val differentDigest =
            java.security.MessageDigest
                .getInstance("SHA-384")
                .digest(DIFFERENT_ATTRIBUTES)
        assertFalse(
            QualifiedSignatureVerifier.verifyPrehashed(
                publicKey = keyPair.public,
                algorithm = QualifiedSigningAlgorithm.ECDSA_P384_SHA384,
                digest = differentDigest,
                signature = rawSignature,
            ),
        )
    }

    private fun sign(
        keyPair: KeyPair,
        algorithm: QualifiedSigningAlgorithm,
        content: ByteArray,
    ): ByteArray =
        Signature
            .getInstance(
                when (algorithm) {
                    QualifiedSigningAlgorithm.RSA_PKCS1_SHA384 -> JCA_SHA384_WITH_RSA
                    QualifiedSigningAlgorithm.ECDSA_P384_SHA384 -> JCA_RAW_P384_SHA384
                },
            ).apply {
                initSign(keyPair.private)
                update(content)
            }.sign()

    private companion object {
        val SIGNED_ATTRIBUTES = "qualified signed attributes".encodeToByteArray()
        val DIFFERENT_ATTRIBUTES = "different signed attributes".encodeToByteArray()

        const val RSA_KEY_ALGORITHM = "RSA"
        const val EC_KEY_ALGORITHM = "EC"
        const val P384_CURVE_NAME = "secp384r1"
        const val JCA_SHA384_WITH_RSA = "SHA384withRSA"
        const val JCA_RAW_P384_SHA384 = "SHA384withECDSAinP1363Format"
        const val FIRST_SIGNATURE_BYTE_OFFSET = 0
        const val SINGLE_BIT_CORRUPTION_MASK = 1
    }
}
