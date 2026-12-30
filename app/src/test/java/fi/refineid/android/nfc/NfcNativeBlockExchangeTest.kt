// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class NfcNativeBlockExchangeTest {
    private class ScriptedChannel(
        override val maximumTransceiveLength: Int = MAXIMUM_COMMAND_LENGTH,
        private val result: () -> NfcTransceiveResult,
    ) : NfcCardChannel {
        var transceiveCount = 0
            private set

        override fun transceive(command: ByteArray): NfcTransceiveResult {
            transceiveCount += 1
            return result()
        }
    }

    @Test
    fun responseIsTaggedAndPassedThrough() {
        val channel =
            ScriptedChannel {
                NfcTransceiveResult.Response(SYNTHETIC_RESPONSE.copyOf())
            }
        val exchange = NfcNativeBlockExchange(channel)

        val reply = exchange.exchangePublic(SYNTHETIC_COMMAND.copyOf())

        assertArrayEquals(
            byteArrayOf(
                REPLY_RESPONSE,
                *SYNTHETIC_RESPONSE,
            ),
            reply,
        )
        assertEquals(1, channel.transceiveCount)
    }

    @Test
    fun credentialPathSubmitsExactlyOnce() {
        val channel =
            ScriptedChannel {
                NfcTransceiveResult.Response(SYNTHETIC_RESPONSE.copyOf())
            }
        val exchange = NfcNativeBlockExchange(channel)

        exchange.exchangeCredential(SYNTHETIC_COMMAND.copyOf())

        assertEquals(1, channel.transceiveCount)
    }

    @Test
    fun lostTagUsesOnlyTheTypedTag() {
        val exchange =
            NfcNativeBlockExchange(ScriptedChannel { NfcTransceiveResult.CardLost })

        val reply = exchange.exchangePublic(SYNTHETIC_COMMAND.copyOf())

        assertArrayEquals(
            byteArrayOf(REPLY_NO_CARD),
            reply,
        )
    }

    @Test
    fun failedTransceiveLeavesCardStateUncertain() {
        val exchange =
            NfcNativeBlockExchange(ScriptedChannel { NfcTransceiveResult.TransceiveFailed })

        val reply = exchange.exchangePublic(SYNTHETIC_COMMAND.copyOf())

        assertArrayEquals(
            byteArrayOf(REPLY_TIMEOUT_UNKNOWN_STATE),
            reply,
        )
    }

    @Test
    fun responseShorterThanAStatusWordIsProtocolDesync() {
        val exchange =
            NfcNativeBlockExchange(
                ScriptedChannel {
                    NfcTransceiveResult.Response(byteArrayOf(SW1_MORE_DATA))
                },
            )

        val reply = exchange.exchangePublic(SYNTHETIC_COMMAND.copyOf())

        assertArrayEquals(
            byteArrayOf(REPLY_PROTOCOL_DESYNC),
            reply,
        )
    }

    @Test
    fun oversizedResponseIsProtocolDesync() {
        val exchange =
            NfcNativeBlockExchange(
                ScriptedChannel {
                    NfcTransceiveResult.Response(ByteArray(OVERSIZED_RESPONSE_LENGTH))
                },
            )

        val reply = exchange.exchangePublic(SYNTHETIC_COMMAND.copyOf())

        assertArrayEquals(
            byteArrayOf(REPLY_PROTOCOL_DESYNC),
            reply,
        )
    }

    @Test
    fun emptyAndOversizedCommandsNeverReachTheCard() {
        val channel =
            ScriptedChannel {
                NfcTransceiveResult.Response(SYNTHETIC_RESPONSE.copyOf())
            }
        val exchange = NfcNativeBlockExchange(channel)

        val emptyReply = exchange.exchangePublic(byteArrayOf())
        val oversizedReply =
            exchange.exchangePublic(ByteArray(MAXIMUM_COMMAND_LENGTH + 1))

        assertArrayEquals(
            byteArrayOf(REPLY_BACKEND_FAILURE),
            emptyReply,
        )
        assertArrayEquals(
            byteArrayOf(REPLY_BACKEND_FAILURE),
            oversizedReply,
        )
        assertEquals(0, channel.transceiveCount)
    }

    private companion object {
        // Android JNI contract, native/refineid-android-core/src/jni_card_exchange.rs.
        // Independent expected bytes also catch drift in the Kotlin enum.
        const val REPLY_RESPONSE: Byte = 0
        const val REPLY_NO_CARD: Byte = 1
        const val REPLY_TIMEOUT_UNKNOWN_STATE: Byte = 2
        const val REPLY_PROTOCOL_DESYNC: Byte = 4
        const val REPLY_BACKEND_FAILURE: Byte = 6

        // ISO/IEC 7816-4, command-response pairs and SELECT FILE.
        const val INTERINDUSTRY_CLASS: Byte = 0
        const val SELECT_FILE: Byte = 0xA4.toByte()
        const val SELECT_BY_FILE_ID: Byte = 0
        const val NO_RESPONSE_DATA: Byte = 0x0C
        val SYNTHETIC_COMMAND = byteArrayOf(INTERINDUSTRY_CLASS, SELECT_FILE, SELECT_BY_FILE_ID, NO_RESPONSE_DATA)

        // ISO/IEC 7816-4, status bytes SW1-SW2 and extended Le.
        const val SW1_NORMAL: Byte = 0x90.toByte()
        const val SW2_SUCCESS: Byte = 0
        const val SW1_MORE_DATA: Byte = 0x61
        val SYNTHETIC_RESPONSE = "A".encodeToByteArray() + byteArrayOf(SW1_NORMAL, SW2_SUCCESS)
        val OVERSIZED_RESPONSE_LENGTH = UShort.MAX_VALUE.toInt() + 1 + Short.SIZE_BYTES + 1

        // Short case 4 APDU: header, Lc, data, Le (ISO/IEC 7816-4).
        val MAXIMUM_COMMAND_LENGTH =
            SYNTHETIC_COMMAND.size + Byte.SIZE_BYTES + UByte.MAX_VALUE.toInt() + Byte.SIZE_BYTES
    }
}
