// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.NativeCardKeyProfile
import fi.refineid.android.core.cardSignature
import uniffi.refineid_doc_sign_android.EcdsaCurve
import uniffi.refineid_doc_sign_android.cardEcdsaRaw

/** RAPP v26.11.2 section 9.2 uses fixed-width r || s for EC signatures. */
internal object RappEcdsaWireSignature {
    fun curve(keyProfile: NativeCardKeyProfile): EcdsaCurve? =
        when (keyProfile) {
            NativeCardKeyProfile.ECDSA_P256 -> EcdsaCurve.P256
            NativeCardKeyProfile.ECDSA_P384 -> EcdsaCurve.P384
            NativeCardKeyProfile.RSA_2048, NativeCardKeyProfile.RSA_3072 -> null
        }

    fun toRaw(
        signature: ByteArray,
        curve: EcdsaCurve,
    ): ByteArray? = cardSignature { cardEcdsaRaw(signature, curve) }
}
