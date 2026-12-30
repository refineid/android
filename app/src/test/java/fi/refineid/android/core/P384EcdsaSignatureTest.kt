// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Test
import java.security.SecureRandom

class P384EcdsaSignatureTest {
    @Test
    fun missingNativeConverterFailsClosed() {
        org.junit.Assert.assertNull(cardSignature { throw UnsatisfiedLinkError() })
    }

    @Test
    fun roundtripPreservesRawSignature() {
        val random = SecureRandom()
        for (i in 0 until ROUND_TRIPS) {
            val raw = ByteArray(RAW_BYTES).also { random.nextBytes(it) }
            val der = P384EcdsaSignature.toDer(raw)
            val recovered = P384EcdsaSignature.fromDer(der)
            assertArrayEquals("Failed on iteration $i", raw, recovered)
        }
    }

    @Test
    fun fromDerHandlesAlreadyRawSignature() {
        val raw = ByteArray(RAW_BYTES) { it.toByte() }
        val result = P384EcdsaSignature.fromDer(raw)
        assertArrayEquals(raw, result)
    }

    @Test
    fun roundtripWithHighBitSetCoordinates() {
        val raw = ByteArray(RAW_BYTES)
        raw[0] = Byte.MIN_VALUE
        raw[1] = 0x01
        raw[COORDINATE_BYTES] = (-1).toByte()
        raw[COORDINATE_BYTES + 1] = Byte.MAX_VALUE
        val der = P384EcdsaSignature.toDer(raw)
        val recovered = P384EcdsaSignature.fromDer(der)
        assertArrayEquals(raw, recovered)
    }

    @Test
    fun roundtripWithLeadingZerosCoordinates() {
        val raw = ByteArray(RAW_BYTES)
        raw[0] = 0x00
        raw[1] = SMALL_R
        raw[COORDINATE_BYTES] = 0x00
        raw[COORDINATE_BYTES + 1] = SMALL_S
        val der = P384EcdsaSignature.toDer(raw)
        val recovered = P384EcdsaSignature.fromDer(der)
        assertArrayEquals(raw, recovered)
    }

    @Test(expected = IllegalArgumentException::class)
    fun fromDerRejectsInvalidHeader() {
        val invalid = "0204010203040506".hexToByteArray()
        P384EcdsaSignature.fromDer(invalid)
    }

    @Test
    fun rejectsMalformedDerInsteadOfTruncatingCoordinates() {
        val oversized = "30360231" + "01".repeat(COORDINATE_BYTES + 1) + "020101"
        val negative = "3006020180020101"
        val redundantPad = "300702020001020101"
        val trailing = "300602010102010100"
        for (encoded in listOf(oversized, negative, redundantPad, trailing)) {
            org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
                P384EcdsaSignature.fromDer(encoded.hexToByteArray())
            }
        }
    }

    private companion object {
        const val ROUND_TRIPS = 50
        const val COORDINATE_BYTES = 48
        const val RAW_BYTES = COORDINATE_BYTES + COORDINATE_BYTES
        const val SMALL_R: Byte = 5
        const val SMALL_S: Byte = 9
    }
}
