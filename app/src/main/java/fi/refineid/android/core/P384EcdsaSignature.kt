// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import uniffi.refineid_doc_sign_android.EcdsaCurve
import uniffi.refineid_doc_sign_android.cardEcdsaRaw
import uniffi.refineid_doc_sign_android.cardP384Der

internal object P384EcdsaSignature {
    fun toDer(rawSignature: ByteArray): ByteArray = requireNotNull(cardSignature { cardP384Der(rawSignature) })

    fun fromDer(derSignature: ByteArray): ByteArray =
        requireNotNull(
            cardSignature {
                cardEcdsaRaw(derSignature, EcdsaCurve.P384)
            },
        )
}

/** A missing native binding must fail through the same path as an invalid encoding. */
internal inline fun cardSignature(convert: () -> ByteArray?): ByteArray? =
    try {
        convert()
    } catch (_: LinkageError) {
        null
    }
