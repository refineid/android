// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

@file:Suppress(
    "TooGenericExceptionCaught",
    "SwallowedException",
    "MaxLineLength",
)

package fi.refineid.android.rapp

import android.os.Handler
import android.os.Looper
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeAuthenticationSignature
import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.P384EcdsaSignature
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.primedAuthenticationCertificate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import uniffi.refineid_rapp.RappCardKeyProfile
import uniffi.refineid_rapp.RappSignatureAlgorithm
import java.security.MessageDigest

/**
 * AuthenticationCardService backed by a paired remote proxy phone over RAPP.
 */
internal class RemoteAuthenticationCardService(
    private val scope: CoroutineScope,
    private val remoteCardModel: RemoteCardModel,
) : AuthenticationCardService {
    override val requiresLocalPin: Boolean
        get() = false

    private val mainHandler = Handler(Looper.getMainLooper())

    override fun requestAuthenticationCertificate(onResult: (NativeAuthenticationCertificate?) -> Unit) {
        val offeredDer = remoteCardModel.offeredCertificateDer
        if (offeredDer != null) {
            // The parser clears its input. The StateFlow still owns the offered certificate.
            onResult(primedAuthenticationCertificate(offeredDer.copyOf()))
            return
        }

        scope.launch(Dispatchers.IO) {
            val certDer = remoteCardModel.readAuthenticationCertificate()?.toWire()
            val parsed = certDer?.let(::primedAuthenticationCertificate)
            mainHandler.post { onResult(parsed) }
        }
    }

    override fun signAuthenticationMessage(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        message: ByteArray,
    ): AuthenticationSignResult {
        pin1.close()
        val digest =
            try {
                MessageDigest.getInstance(algorithm.digest.jcaName).digest(message)
            } catch (_: Exception) {
                return AuthenticationSignResult.Failure(AuthenticationSignFailure.BRIDGE_ERROR)
            }
        return signDigest(algorithm, digest)
    }

    override fun signAuthenticationDigest(
        algorithm: AuthenticationSigningAlgorithm,
        pin1: Pin1Submission,
        digest: ByteArray,
    ): AuthenticationSignResult {
        pin1.close()
        return signDigest(algorithm, digest)
    }

    private fun signDigest(
        algorithm: AuthenticationSigningAlgorithm,
        digest: ByteArray,
    ): AuthenticationSignResult {
        val rappAlgorithm =
            when (algorithm) {
                AuthenticationSigningAlgorithm.ECDSA_P384_SHA256 -> RappSignatureAlgorithm.ECDSA_SHA256
                AuthenticationSigningAlgorithm.ECDSA_P384_SHA384 -> RappSignatureAlgorithm.ECDSA_SHA384
                AuthenticationSigningAlgorithm.RSA_PKCS1_SHA256 -> RappSignatureAlgorithm.RSA_PKCS1_SHA256
                AuthenticationSigningAlgorithm.RSA_PKCS1_SHA384 -> RappSignatureAlgorithm.RSA_PKCS1_SHA384
                AuthenticationSigningAlgorithm.RSA_PKCS1_SHA512 -> RappSignatureAlgorithm.RSA_PKCS1_SHA512
                AuthenticationSigningAlgorithm.RSA_PSS_SHA256 -> RappSignatureAlgorithm.RSA_PSS_SHA256
                else -> return AuthenticationSignResult.Failure(AuthenticationSignFailure.KEY_PROFILE_MISMATCH)
            }

        val rappKeyProfile =
            when (algorithm.keyProfile) {
                NativeCardKeyProfile.ECDSA_P384 -> RappCardKeyProfile.ECDSA_P384
                NativeCardKeyProfile.ECDSA_P256 -> RappCardKeyProfile.ECDSA_P256
                NativeCardKeyProfile.RSA_3072 -> RappCardKeyProfile.RSA3072
                NativeCardKeyProfile.RSA_2048 -> RappCardKeyProfile.RSA2048
            }

        val wireSig =
            runBlocking(Dispatchers.IO) {
                remoteCardModel.browserAuthenticate(
                    origin = "Web Browser",
                    keyProfile = rappKeyProfile,
                    algorithm = rappAlgorithm,
                    digest = digest,
                    timeoutMs = AUTHENTICATION_TIMEOUT_MS,
                )
            } ?: return AuthenticationSignResult.Failure(AuthenticationSignFailure.CARD_UNAVAILABLE)

        val rawSig =
            if (algorithm.keyProfile == NativeCardKeyProfile.ECDSA_P384) {
                try {
                    P384EcdsaSignature.fromDer(wireSig)
                } catch (_: Exception) {
                    return AuthenticationSignResult.Failure(AuthenticationSignFailure.BRIDGE_ERROR)
                }
            } else {
                wireSig
            }

        return AuthenticationSignResult.Success(
            NativeAuthenticationSignature(
                algorithm = algorithm,
                ownedBytes = rawSig,
            ),
        )
    }

    private companion object {
        const val AUTHENTICATION_TIMEOUT_MS = 60_000L
    }
}
