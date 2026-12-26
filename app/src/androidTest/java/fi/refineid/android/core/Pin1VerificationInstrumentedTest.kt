// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises the shipped JNI boundary with a synthetic card, without touching hardware. */
@RunWith(AndroidJUnit4::class)
internal class Pin1VerificationInstrumentedTest {
    @Test
    fun standaloneVerificationUsesCredentialVerifyWithoutSigning() {
        assertTrue(NativeCore.isLoaded)
        val exchange = SyntheticCard()
        val candidate = Pin1Submission.fromOwnedBytes(ByteArray(PIN1_MINIMUM_LENGTH) { DIGIT_ZERO_BYTE })
        val verification = NativePin1Verification.verify(candidate, exchange)
        assertEquals(EXPECTED_VERIFIED_PUBLIC_CALLS, exchange.publicCalls)
        assertEquals(Pin1VerificationResult.VERIFIED, verification.result)
        assertEquals(EXPECTED_CREDENTIAL_CALLS, exchange.credentialCalls)
        assertTrue(runCatching { candidate.copyBytes() }.isFailure)
    }

    @Test
    fun malformedPreflightNeverPresentsCredential() {
        val exchange = SyntheticCard(malformed = true)
        val candidate = Pin1Submission.fromOwnedBytes(ByteArray(PIN1_MINIMUM_LENGTH) { DIGIT_ZERO_BYTE })
        val verification = NativePin1Verification.verify(candidate, exchange)
        assertEquals(Pin1VerificationResult.TRANSPORT_ERROR, verification.result)
        assertEquals(NO_CREDENTIAL_CALLS, exchange.credentialCalls)
    }

    @Test
    fun unactivatedPinNeverPresentsCredential() {
        val exchange = SyntheticCard(activationProbe = ActivationProbe.UNCHANGED)
        val candidate = Pin1Submission.fromOwnedBytes(ByteArray(PIN1_MINIMUM_LENGTH) { DIGIT_ZERO_BYTE })
        val verification = NativePin1Verification.verify(candidate, exchange)
        assertEquals(Pin1VerificationResult.BRIDGE_ERROR, verification.result)
        assertEquals(NO_CREDENTIAL_CALLS, exchange.credentialCalls)
    }

    @Test
    fun activationChannelRefusalMapsToTransportWithoutPresentingCredential() {
        val exchange = SyntheticCard(activationProbe = ActivationProbe.CHANNEL_REFUSED)
        val candidate = Pin1Submission.fromOwnedBytes(ByteArray(PIN1_MINIMUM_LENGTH) { DIGIT_ZERO_BYTE })
        val verification = NativePin1Verification.verify(candidate, exchange)
        assertEquals(Pin1VerificationResult.TRANSPORT_ERROR, verification.result)
        assertEquals(NO_CREDENTIAL_CALLS, exchange.credentialCalls)
    }

    private enum class ActivationProbe {
        ACTIVATED,
        UNCHANGED,
        CHANNEL_REFUSED,
    }

    private class SyntheticCard(
        private val malformed: Boolean = false,
        private val activationProbe: ActivationProbe = ActivationProbe.ACTIVATED,
    ) : NativeBlockExchange {
        var credentialCalls = 0
        var publicCalls = 0

        override fun exchangePublic(block: ByteArray): ByteArray {
            publicCalls++
            return when (block[INSTRUCTION_OFFSET]) {
                SELECT -> {
                    reply(SUCCESS_SW1, SUCCESS_SW2)
                }

                GET_DATA -> {
                    when (activationProbe) {
                        ActivationProbe.ACTIVATED -> {
                            reply(
                                SUCCESS_SW1,
                                SUCCESS_SW2,
                                PIN_CHANGED_TAG_HIGH,
                                PIN_CHANGED_TAG_LOW,
                                PIN_CHANGED_LENGTH,
                                PIN_CHANGED_FLAG_CHANGED,
                            )
                        }

                        ActivationProbe.UNCHANGED -> {
                            reply(
                                SUCCESS_SW1,
                                SUCCESS_SW2,
                                PIN_CHANGED_TAG_HIGH,
                                PIN_CHANGED_TAG_LOW,
                                PIN_CHANGED_LENGTH,
                                PIN_CHANGED_FLAG_UNCHANGED,
                            )
                        }

                        ActivationProbe.CHANNEL_REFUSED -> {
                            reply(SECURITY_NOT_SATISFIED_SW1, SECURITY_NOT_SATISFIED_SW2)
                        }
                    }
                }

                VERIFY -> {
                    if (malformed) {
                        byteArrayOf(
                            NativeExchangeReplyTag.RESPONSE.wireValue,
                        )
                    } else {
                        reply(RETRIES_SW1, PRISTINE_SW2)
                    }
                }

                else -> {
                    error("unexpected public operation")
                }
            }
        }

        override fun exchangeCredential(block: ByteArray): ByteArray {
            assertEquals(VERIFY, block[INSTRUCTION_OFFSET])
            credentialCalls++
            return reply(SUCCESS_SW1, SUCCESS_SW2)
        }
    }

    private companion object {
        const val INSTRUCTION_OFFSET = 1
        const val NO_CREDENTIAL_CALLS = 0
        const val EXPECTED_CREDENTIAL_CALLS = 1

        /** SELECT, VERIFY retry probe, and two GET DATA activation probes (PIN1 and PIN2). */
        const val EXPECTED_VERIFIED_PUBLIC_CALLS = 4

        /** ISO/IEC 7816-4 SELECT instruction. */
        const val SELECT: Byte = 0xA4.toByte()

        /** ISO/IEC 7816-4 VERIFY instruction. */
        const val VERIFY: Byte = 0x20

        /** ISO/IEC 7816-4 odd-INS GET DATA instruction used for PIN container reads. */
        const val GET_DATA: Byte = 0xCB.toByte()

        /** High byte of the PIN changed tag (DF 2F, FINEID S1 v4.2 section 3.15.3). */
        const val PIN_CHANGED_TAG_HIGH: Byte = 0xDF.toByte()

        /** Low byte of the PIN changed tag (DF 2F, FINEID S1 v4.2 section 3.15.3). */
        const val PIN_CHANGED_TAG_LOW: Byte = 0x2F

        /** Length of the PIN changed flag value (FINEID S1 v4.2 section 3.15.3). */
        const val PIN_CHANGED_LENGTH: Byte = 0x01

        /** PIN has never been changed since manufacture (FINEID S1 v4.2 section 3.15.3). */
        const val PIN_CHANGED_FLAG_UNCHANGED: Byte = 0x00

        /** PIN has been changed since manufacture (FINEID S1 v4.2 section 3.15.3). */
        const val PIN_CHANGED_FLAG_CHANGED: Byte = 0x01

        const val SUCCESS_SW1: Byte = 0x90.toByte()
        const val SUCCESS_SW2: Byte = 0x00
        const val RETRIES_SW1: Byte = 0x63
        const val PRISTINE_SW2: Byte = 0xC5.toByte()

        /** ISO/IEC 7816-4 security status not satisfied (6982). */
        const val SECURITY_NOT_SATISFIED_SW1: Byte = 0x69
        const val SECURITY_NOT_SATISFIED_SW2: Byte = 0x82.toByte()

        fun reply(
            sw1: Byte,
            sw2: Byte,
            vararg body: Byte,
        ): ByteArray = byteArrayOf(NativeExchangeReplyTag.RESPONSE.wireValue, *body, sw1, sw2)
    }
}
