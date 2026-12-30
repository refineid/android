// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import fi.refineid.android.testutil.TestCertificates
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/** Run in a dedicated host JVM with the production card JNI library. */
internal object CardCertificateBridgeCheck {
    private const val RSA_SMALL_BITS = 2048
    private const val RSA_LARGE_BITS = 3072

    @JvmStatic
    fun main(args: Array<String>) {
        check(args.isEmpty() && NativeCore.isLoaded)
        val issuer = TestCertificates.keyPair()

        fun certificate(subject: KeyPair) =
            TestCertificates.certificate(
                subjectCommonName = "Synthetic card",
                subjectKey = subject,
                issuerCommonName = "Synthetic issuer",
                issuerKey = issuer,
                serialNumber = 1,
                // TestCertificates emits GeneralizedTime. RFC 5280 requires it from 2050 onward.
                notBefore = "20510101000000Z",
                notAfter = "20610101000000Z",
                certificateAuthority = false,
            )

        val rsa = KeyPairGenerator.getInstance("RSA")
        val ec = KeyPairGenerator.getInstance("EC")
        for (profile in NativeCardKeyProfile.entries) {
            val key =
                when (profile) {
                    NativeCardKeyProfile.ECDSA_P256 -> {
                        TestCertificates.keyPair()
                    }

                    NativeCardKeyProfile.ECDSA_P384 -> {
                        ec
                            .apply {
                                initialize(
                                    ECGenParameterSpec("secp384r1"),
                                )
                            }.generateKeyPair()
                    }

                    NativeCardKeyProfile.RSA_2048 -> {
                        rsa.apply { initialize(RSA_SMALL_BITS) }.generateKeyPair()
                    }

                    NativeCardKeyProfile.RSA_3072 -> {
                        rsa.apply { initialize(RSA_LARGE_BITS) }.generateKeyPair()
                    }
                }
            val der = certificate(key)
            val copy = der.copyOf()
            checkNotNull(primedAuthenticationCertificate(copy)) { profile.name }.use {
                check(it.keyProfile == profile && it.copyDer().contentEquals(der))
            }
            check(copy.all { it == 0.toByte() })
            checkNotNull(primedQualifiedCertificate(der.copyOf())).use { check(it.keyProfile == profile) }
            val trailing = der + der
            check(primedAuthenticationCertificate(trailing) == null)
            check(trailing.all { it == 0.toByte() })
        }
        check(primedAuthenticationCertificate(byteArrayOf()) == null)
    }
}
