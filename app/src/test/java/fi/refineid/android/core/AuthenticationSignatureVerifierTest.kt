// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

class AuthenticationSignatureVerifierTest {
    @Test
    fun verifiesEveryRsaAuthenticationSchemeAndRejectsAnotherMessage() {
        val keyPair =
            KeyPairGenerator
                .getInstance("RSA")
                .apply { initialize(RSA_3072_KEY_LENGTH_BITS) }
                .generateKeyPair()

        for (algorithm in listOf(
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA256,
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA384,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA384,
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA512,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA512,
        )) {
            val signature = sign(keyPair, algorithm, MESSAGE)
            val digest = digest(algorithm, MESSAGE)
            val otherDigest = digest(algorithm, OTHER_MESSAGE)
            assertTrue(
                AuthenticationSignatureVerifier.verify(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    message = MESSAGE,
                    signature = signature,
                ),
            )
            assertFalse(
                AuthenticationSignatureVerifier.verify(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    message = OTHER_MESSAGE,
                    signature = signature,
                ),
            )
            assertTrue(
                AuthenticationSignatureVerifier.verifyPrehashed(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    digest = digest,
                    signature = signature,
                ),
            )
            assertFalse(
                AuthenticationSignatureVerifier.verifyPrehashed(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    digest = otherDigest,
                    signature = signature,
                ),
            )
        }
    }

    @Test
    fun rejectsOtherPssSaltAndMaskProfiles() {
        val key =
            KeyPairGenerator
                .getInstance("RSA")
                .apply { initialize(RSA_3072_KEY_LENGTH_BITS) }
                .generateKeyPair()
        for (scheme in AuthenticationSigningAlgorithm.entries.filter { it.isRsaPss() }) {
            val hash = scheme.digest
            val otherMask =
                when (hash) {
                    AuthenticationDigest.SHA256 -> MGF1ParameterSpec.SHA384
                    AuthenticationDigest.SHA384, AuthenticationDigest.SHA512 -> MGF1ParameterSpec.SHA256
                }
            val profile = hash.rsaPssParameters()
            val wrongSalt = profile.mgfParameters to (profile.saltLength - 1)
            val wrongMask = otherMask to profile.saltLength
            for ((mask, salt) in listOf(wrongSalt, wrongMask)) {
                val signer = Signature.getInstance("RSASSA-PSS")
                val params = PSSParameterSpec(hash.jcaName, profile.mgfAlgorithm, mask, salt, profile.trailerField)
                signer.setParameter(params)
                signer.initSign(key.private)
                signer.update(MESSAGE)
                val signature = signer.sign()
                val digest = digest(scheme, MESSAGE)
                assertFalse(AuthenticationSignatureVerifier.verifyPrehashed(key.public, scheme, digest, signature))
            }
        }
    }

    @Test
    fun verifiesBothP384AuthenticationSchemesFromRawCardShape() {
        val keyPair =
            KeyPairGenerator
                .getInstance("EC")
                .apply { initialize(ECGenParameterSpec("secp384r1")) }
                .generateKeyPair()

        for (algorithm in listOf(
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA256,
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA384,
        )) {
            val rawSignature = sign(keyPair, algorithm, MESSAGE)
            val digest = digest(algorithm, MESSAGE)
            val otherDigest = digest(algorithm, OTHER_MESSAGE)
            assertTrue(
                AuthenticationSignatureVerifier.verify(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    message = MESSAGE,
                    signature = rawSignature,
                ),
            )
            assertTrue(
                AuthenticationSignatureVerifier.verifyPrehashed(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    digest = digest,
                    signature = rawSignature,
                ),
            )
            assertFalse(
                AuthenticationSignatureVerifier.verifyPrehashed(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    digest = otherDigest,
                    signature = rawSignature,
                ),
            )
            rawSignature[FIRST_SIGNATURE_BYTE_OFFSET] =
                (
                    rawSignature[FIRST_SIGNATURE_BYTE_OFFSET].toInt() xor
                        SINGLE_BIT_CORRUPTION_MASK
                ).toByte()
            assertFalse(
                AuthenticationSignatureVerifier.verify(
                    publicKey = keyPair.public,
                    algorithm = algorithm,
                    message = MESSAGE,
                    signature = rawSignature,
                ),
            )
        }
    }

    private fun sign(
        keyPair: KeyPair,
        algorithm: AuthenticationSigningAlgorithm,
        message: ByteArray,
    ): ByteArray {
        val signer =
            Signature.getInstance(
                when (algorithm) {
                    AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256 -> "SHA256withRSA"
                    AuthenticationSigningAlgorithm.RSA_PSS_SHA256 -> "RSASSA-PSS"
                    AuthenticationSigningAlgorithm.ECDSA_P384_SHA256 -> "SHA256withECDSAinP1363Format"
                    AuthenticationSigningAlgorithm.ECDSA_P384_SHA384 -> "SHA384withECDSAinP1363Format"
                    AuthenticationSigningAlgorithm.RSA_PKCS1_SHA384 -> "SHA384withRSA"
                    AuthenticationSigningAlgorithm.RSA_PSS_SHA384 -> "RSASSA-PSS"
                    AuthenticationSigningAlgorithm.RSA_PKCS1_SHA512 -> "SHA512withRSA"
                    AuthenticationSigningAlgorithm.RSA_PSS_SHA512 -> "RSASSA-PSS"
                },
            )
        if (algorithm.isRsaPss()) {
            signer.setParameter(algorithm.digest.rsaPssParameters())
        }
        signer.initSign(keyPair.private)
        signer.update(message)
        return signer.sign()
    }

    private fun digest(
        algorithm: AuthenticationSigningAlgorithm,
        message: ByteArray,
    ): ByteArray = MessageDigest.getInstance(algorithm.digest.jcaName).digest(message)

    private fun AuthenticationSigningAlgorithm.isRsaPss(): Boolean =
        when (this) {
            AuthenticationSigningAlgorithm.RSA_PSS_SHA256,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA384,
            AuthenticationSigningAlgorithm.RSA_PSS_SHA512,
            -> true

            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256,
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA256,
            AuthenticationSigningAlgorithm.ECDSA_P384_SHA384,
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA384,
            AuthenticationSigningAlgorithm.RSA_PKCS1_SHA512,
            -> false
        }

    private fun AuthenticationDigest.rsaPssParameters(): PSSParameterSpec =
        PSSParameterSpec(
            jcaName,
            MASK_GENERATION_FUNCTION_NAME,
            when (this) {
                AuthenticationDigest.SHA256 -> MGF1ParameterSpec.SHA256
                AuthenticationDigest.SHA384 -> MGF1ParameterSpec.SHA384
                AuthenticationDigest.SHA512 -> MGF1ParameterSpec.SHA512
            },
            length,
            PSSParameterSpec.DEFAULT.trailerField,
        )

    private companion object {
        val MESSAGE = "authentication request".encodeToByteArray()
        val OTHER_MESSAGE = "different request".encodeToByteArray()

        const val MASK_GENERATION_FUNCTION_NAME = "MGF1"

        const val FIRST_SIGNATURE_BYTE_OFFSET = 0
        const val SINGLE_BIT_CORRUPTION_MASK = 1
    }
}
