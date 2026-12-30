// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.NativeCardKeyProfile
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import uniffi.refineid_doc_sign_android.EcdsaCurve

class RappEcdsaWireSignatureTest {
    private fun der(
        r: ByteArray,
        s: ByteArray,
    ): ByteArray {
        val body = byteArrayOf(INTEGER, r.size.toByte()) + r + byteArrayOf(INTEGER, s.size.toByte()) + s
        val header =
            if (body.size < LONG_FORM) {
                byteArrayOf(SEQUENCE, body.size.toByte())
            } else {
                byteArrayOf(SEQUENCE, ONE_LENGTH_BYTE, body.size.toByte())
            }
        return header + body
    }

    @Test
    fun coordinateSizesFollowTheKeyProfile() {
        assertEquals(EcdsaCurve.P256, RappEcdsaWireSignature.curve(NativeCardKeyProfile.ECDSA_P256))
        assertEquals(EcdsaCurve.P384, RappEcdsaWireSignature.curve(NativeCardKeyProfile.ECDSA_P384))
        assertNull(RappEcdsaWireSignature.curve(NativeCardKeyProfile.RSA_2048))
        assertNull(RappEcdsaWireSignature.curve(NativeCardKeyProfile.RSA_3072))
    }

    @Test
    fun fixedWidthInputPassesThroughEvenWhenItLooksLikeDer() {
        val raw = ByteArray(P384 + P384) { SEQUENCE }
        assertArrayEquals(raw, RappEcdsaWireSignature.toRaw(raw, EcdsaCurve.P384))
    }

    @Test
    fun derWithShortCoordinatesIsLeftPadded() {
        val r = byteArrayOf(0x01, 0x02)
        val s = byteArrayOf(SHORT_S)
        val raw = requireNotNull(RappEcdsaWireSignature.toRaw(der(r, s), EcdsaCurve.P256))
        val expected = ByteArray(2 * P256)
        expected[P256 - 2] = 0x01
        expected[P256 - 1] = 0x02
        expected[2 * P256 - 1] = SHORT_S
        assertArrayEquals(expected, raw)
    }

    @Test
    fun derPositivePrefixIsStripped() {
        val r = byteArrayOf(0x00) + ByteArray(P384) { Byte.MIN_VALUE }
        val s = byteArrayOf(0x00) + ByteArray(P384) { (-1).toByte() }
        val raw = requireNotNull(RappEcdsaWireSignature.toRaw(der(r, s), EcdsaCurve.P384))
        assertArrayEquals(ByteArray(P384) { Byte.MIN_VALUE } + ByteArray(P384) { (-1).toByte() }, raw)
    }

    @Test
    fun coordinateWiderThanTheCurveIsRefused() {
        val wide = ByteArray(P256 + 1) { SHORT_S }
        assertNull(RappEcdsaWireSignature.toRaw(der(wide, byteArrayOf(0x01)), EcdsaCurve.P256))
    }

    @Test
    fun malformedAndTrailingInputIsRefused() {
        assertNull(RappEcdsaWireSignature.toRaw(byteArrayOf(SEQUENCE, INTEGER, INTEGER), EcdsaCurve.P256))
        val trailing = der(byteArrayOf(0x01), byteArrayOf(0x02)) + byteArrayOf(0x00)
        assertNull(RappEcdsaWireSignature.toRaw(trailing, EcdsaCurve.P256))
    }

    private companion object {
        const val P256 = 32
        const val SHORT_S: Byte = 0x7f
        const val P384 = 48
        const val SEQUENCE: Byte = 0x30
        const val INTEGER: Byte = 0x02
        const val ONE_LENGTH_BYTE: Byte = 0x81.toByte()
        const val LONG_FORM = 0x80
    }
}
