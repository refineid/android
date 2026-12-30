// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertEquals
import org.junit.Test

class NativeCcidSessionTest {
    @Test
    fun decodesReadyReplyWithExchangeLevelMessageLengthAndFeatures() {
        val reply =
            java.nio.ByteBuffer
                .allocate(Byte.SIZE_BYTES + Byte.SIZE_BYTES + Int.SIZE_BYTES + Int.SIZE_BYTES)
                .put(TAG_READY)
                .put(EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU)
                .putInt(EXPECTED_MAX_MESSAGE_LENGTH)
                .putInt(EXPECTED_FEATURES)
                .array()

        assertEquals(
            NativeCcidConnectResult.Ready(
                exchangeLevel = NativeCcidExchangeLevel.SHORT_AND_EXTENDED_APDU,
                maximumMessageLength = EXPECTED_MAX_MESSAGE_LENGTH,
                features = EXPECTED_FEATURES,
            ),
            NativeCcidSession.decodeConnectReply(reply),
        )
    }

    @Test
    fun decodesEveryTypedConnectFailureAndRejectsMalformedReplies() {
        assertEquals(NativeCcidConnectResult.NoCard, NativeCcidSession.decodeConnectReply(byteArrayOf(TAG_NO_CARD)))
        assertEquals(
            NativeCcidConnectResult.CardError,
            NativeCcidSession.decodeConnectReply(byteArrayOf(TAG_CARD_ERROR)),
        )
        assertEquals(
            NativeCcidConnectResult.DescriptorError,
            NativeCcidSession.decodeConnectReply(byteArrayOf(TAG_DESCRIPTOR_ERROR)),
        )
        assertEquals(
            NativeCcidConnectResult.TransportError,
            NativeCcidSession.decodeConnectReply(byteArrayOf(TAG_TRANSPORT_ERROR)),
        )
        assertEquals(NativeCcidConnectResult.BridgeError, NativeCcidSession.decodeConnectReply(byteArrayOf()))
        assertEquals(NativeCcidConnectResult.BridgeError, NativeCcidSession.decodeConnectReply(byteArrayOf(TAG_READY)))
        assertEquals(
            NativeCcidConnectResult.BridgeError,
            NativeCcidSession.decodeConnectReply(byteArrayOf(TAG_UNKNOWN)),
        )
    }

    private companion object {
        const val TAG_READY: Byte = 1
        const val TAG_NO_CARD: Byte = 2
        const val TAG_CARD_ERROR: Byte = 3
        const val TAG_DESCRIPTOR_ERROR: Byte = 4
        const val TAG_TRANSPORT_ERROR: Byte = 5
        const val TAG_UNKNOWN: Byte = 0x7F
        const val EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU: Byte = 3
        const val EXPECTED_MAX_MESSAGE_LENGTH = 271
        const val EXPECTED_FEATURES = 0x000400BA
    }
}
