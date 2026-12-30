// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

internal class NativePin1VerificationTest {
    @Test
    fun decodesVerificationAndRejectionWithoutAcceptingSigningPayloads() {
        val success = byteArrayOf(VERIFIED_TAG)
        assertEquals(Pin1Verification(Pin1VerificationResult.VERIFIED), NativePin1Verification.decode(success))
        assertTrue(success.all { it == CLEARED_BYTE })
        val wrongPin = byteArrayOf(WRONG_PIN_TAG, SYNTHETIC_RETRIES_LEFT)
        assertEquals(
            Pin1Verification(Pin1VerificationResult.WRONG_PIN, PinRetries(SYNTHETIC_RETRIES_LEFT.toInt())),
            NativePin1Verification.decode(wrongPin),
        )
        assertTrue(wrongPin.all { it == CLEARED_BYTE })
        val malformed =
            listOf(
                byteArrayOf(),
                byteArrayOf(VERIFIED_TAG, VERIFIED_TAG),
                byteArrayOf(UNKNOWN_TAG),
                byteArrayOf(WRONG_PIN_TAG),
                byteArrayOf(WRONG_PIN_TAG, CLEARED_BYTE),
                byteArrayOf(WRONG_PIN_TAG, OUT_OF_RANGE_RETRIES),
            )
        malformed.forEach { reply ->
            assertEquals(Pin1Verification(Pin1VerificationResult.BRIDGE_ERROR), NativePin1Verification.decode(reply))
            assertTrue(reply.all { it == CLEARED_BYTE })
        }
    }

    @Test
    fun wrongPinRequiresAPositiveCounterAndNeverOffersTheLastAttempt() {
        for (value in 0..UByte.MAX_VALUE.toInt()) {
            val reply = byteArrayOf(WRONG_PIN_TAG, value.toByte())
            val answer = NativePin1Verification.decode(reply)
            if (value in 1..COUNTER_NIBBLE) {
                assertEquals(Pin1VerificationResult.WRONG_PIN, answer.result)
                val retries = checkNotNull(answer.remainingRetries)
                assertEquals(value, retries.count)
                assertEquals(value in 2..FINEID_LIMIT, retries.canRetry())
                assertEquals(
                    value in 2..ESTONIAN_LIMIT,
                    retries.canRetry(NativePinReferenceScheme.ESTONIAN.pinTryLimit()),
                )
            } else {
                assertEquals(Pin1Verification(Pin1VerificationResult.BRIDGE_ERROR), answer)
            }
            assertTrue(reply.all { it == CLEARED_BYTE })
        }
    }

    private companion object {
        const val COUNTER_NIBBLE = 0x0F
        const val FINEID_LIMIT = 5
        const val ESTONIAN_LIMIT = 3
        const val VERIFIED_TAG: Byte = 1
        const val WRONG_PIN_TAG: Byte = 7
        const val UNKNOWN_TAG: Byte = 127
        const val SYNTHETIC_RETRIES_LEFT: Byte = 2
        const val OUT_OF_RANGE_RETRIES: Byte = 16
        const val CLEARED_BYTE: Byte = 0
    }
}
