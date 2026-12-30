// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import uniffi.refineid_doc_sign_android.CardRsaProfile
import uniffi.refineid_doc_sign_android.verifyCardRsaPrehash
import java.security.PublicKey
import java.security.interfaces.RSAPublicKey

/** Only the RSA card profile can supply the certificate key for a prehashed response. */
internal fun verifyRsaPrehash(
    publicKey: PublicKey,
    profile: CardRsaProfile,
    digest: ByteArray,
    signature: ByteArray,
): Boolean {
    if (publicKey !is RSAPublicKey || publicKey.modulus.bitLength() != RSA_3072_KEY_LENGTH_BITS) return false
    val spki = publicKey.encoded ?: return false
    return try {
        verifyCardRsaPrehash(spki, profile, digest, signature)
    } catch (_: LinkageError) {
        false
    }
}
