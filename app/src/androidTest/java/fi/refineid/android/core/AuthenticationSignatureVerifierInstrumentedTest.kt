// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

@RunWith(AndroidJUnit4::class)
internal class AuthenticationSignatureVerifierInstrumentedTest {
    @Test
    fun verifiesEveryPrehashedCardAlgorithmWithAndroidProviders() {
        val rsaKeyPair =
            KeyPairGenerator
                .getInstance(JCA_RSA_KEY_ALGORITHM)
                .apply { initialize(RSA_3072_KEY_LENGTH_BITS) }
                .generateKeyPair()
        val ecKeyPair =
            KeyPairGenerator
                .getInstance(JCA_EC_KEY_ALGORITHM)
                .apply { initialize(ECGenParameterSpec(P384_CURVE_NAME)) }
                .generateKeyPair()

        for (algorithm in AuthenticationSigningAlgorithm.entries) {
            val keyPair =
                when (algorithm.keyProfile) {
                    NativeCardKeyProfile.RSA_3072 -> rsaKeyPair

                    NativeCardKeyProfile.ECDSA_P384 -> ecKeyPair

                    NativeCardKeyProfile.RSA_2048,
                    NativeCardKeyProfile.ECDSA_P256,
                    -> throw AssertionError("unexpected authentication key profile")
                }
            val providerSignature = sign(keyPair, algorithm, SYNTHETIC_MESSAGE)
            val cardSignature =
                when (algorithm.keyProfile) {
                    NativeCardKeyProfile.RSA_3072 -> {
                        providerSignature
                    }

                    NativeCardKeyProfile.ECDSA_P384 -> {
                        try {
                            P384EcdsaSignature.fromDer(providerSignature)
                        } finally {
                            providerSignature.fill(ZERO_BYTE)
                        }
                    }

                    NativeCardKeyProfile.RSA_2048,
                    NativeCardKeyProfile.ECDSA_P256,
                    -> {
                        throw AssertionError("unexpected authentication key profile")
                    }
                }
            val digest = digest(algorithm, SYNTHETIC_MESSAGE)
            val alteredDigest = digest.copyOf()
            alteredDigest[FIRST_BYTE_OFFSET] =
                (
                    alteredDigest[FIRST_BYTE_OFFSET].toInt() xor
                        SINGLE_BIT_CORRUPTION_MASK
                ).toByte()

            try {
                assertTrue(
                    AuthenticationSignatureVerifier.verify(
                        publicKey = keyPair.public,
                        algorithm = algorithm,
                        message = SYNTHETIC_MESSAGE,
                        signature = cardSignature,
                    ),
                )
                assertTrue(
                    AuthenticationSignatureVerifier.verifyPrehashed(
                        publicKey = keyPair.public,
                        algorithm = algorithm,
                        digest = digest,
                        signature = cardSignature,
                    ),
                )
                assertFalse(
                    AuthenticationSignatureVerifier.verifyPrehashed(
                        publicKey = keyPair.public,
                        algorithm = algorithm,
                        digest = alteredDigest,
                        signature = cardSignature,
                    ),
                )
            } finally {
                cardSignature.fill(ZERO_BYTE)
                digest.fill(ZERO_BYTE)
                alteredDigest.fill(ZERO_BYTE)
            }
        }
    }

    private fun sign(
        keyPair: KeyPair,
        algorithm: AuthenticationSigningAlgorithm,
        message: ByteArray,
    ): ByteArray {
        val signer = Signature.getInstance(algorithm.jcaSignatureName())
        signer.initSign(keyPair.private)
        signer.update(message)
        return signer.sign()
    }

    private fun digest(
        algorithm: AuthenticationSigningAlgorithm,
        message: ByteArray,
    ): ByteArray = MessageDigest.getInstance(algorithm.jcaDigestName()).digest(message)

    private fun AuthenticationSigningAlgorithm.jcaSignatureName(): String =
        when (this) {
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256 -> JCA_SHA256_WITH_RSA
            AuthenticationSigningAlgorithm.RSA_PSS_SHA256 -> JCA_SHA256_WITH_RSA_PSS
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA256 -> JCA_SHA256_WITH_ECDSA
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA384 -> JCA_SHA384_WITH_ECDSA
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA384 -> JCA_SHA384_WITH_RSA
            AuthenticationSigningAlgorithm.RSA_PSS_SHA384 -> JCA_SHA384_WITH_RSA_PSS
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA512 -> JCA_SHA512_WITH_RSA
            AuthenticationSigningAlgorithm.RSA_PSS_SHA512 -> JCA_SHA512_WITH_RSA_PSS
        }

    private fun AuthenticationSigningAlgorithm.jcaDigestName(): String =
        when (this) {
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA256,
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA256,
            -> JCA_SHA256_DIGEST

            AuthenticationSigningAlgorithm.ECDSA_P384_SHA384,
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA384,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA384,
            -> JCA_SHA384_DIGEST

            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA512,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA512,
            -> JCA_SHA512_DIGEST
        }

    private companion object {
        const val JCA_RSA_KEY_ALGORITHM = "RSA"
        const val JCA_EC_KEY_ALGORITHM = "EC"
        const val P384_CURVE_NAME = "secp384r1"
        const val JCA_SHA256_WITH_RSA = "SHA256withRSA"
        const val JCA_SHA256_WITH_RSA_PSS = "SHA256withRSA/PSS"
        const val JCA_SHA384_WITH_RSA = "SHA384withRSA"
        const val JCA_SHA384_WITH_RSA_PSS = "SHA384withRSA/PSS"
        const val JCA_SHA512_WITH_RSA = "SHA512withRSA"
        const val JCA_SHA512_WITH_RSA_PSS = "SHA512withRSA/PSS"
        const val JCA_SHA256_WITH_ECDSA = "SHA256withECDSA"
        const val JCA_SHA384_WITH_ECDSA = "SHA384withECDSA"
        const val JCA_SHA256_DIGEST = "SHA-256"
        const val JCA_SHA384_DIGEST = "SHA-384"
        const val JCA_SHA512_DIGEST = "SHA-512"

        val SYNTHETIC_MESSAGE = "prehashed browser authentication".encodeToByteArray()

        const val FIRST_BYTE_OFFSET = 0
        const val SINGLE_BIT_CORRUPTION_MASK = 1
        const val ZERO_BYTE: Byte = 0
    }
}
