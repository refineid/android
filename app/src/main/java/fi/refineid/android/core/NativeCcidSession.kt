// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import fi.refineid.android.usb.ccid.CcidUsbHostIo

/** CCID exchange level reported by the native `refineid-ccid` descriptor parser. */
internal enum class NativeCcidExchangeLevel {
    CHARACTER,
    TPDU,
    SHORT_APDU,
    SHORT_AND_EXTENDED_APDU,
}

/** Typed outcome of connecting and activating one USB CCID slot in Rust. */
internal sealed interface NativeCcidConnectResult {
    data class Ready(
        val exchangeLevel: NativeCcidExchangeLevel,
        val maximumMessageLength: Int,
        val features: Int,
    ) : NativeCcidConnectResult

    data object NoCard : NativeCcidConnectResult

    data object CardError : NativeCcidConnectResult

    data object DescriptorError : NativeCcidConnectResult

    data object TransportError : NativeCcidConnectResult

    data object BridgeError : NativeCcidConnectResult
}

/**
 * Native boundary for the held USB CCID session backed by `refineid-ccid`.
 *
 * [connect] parses the USB CCID functional descriptor, activates the card
 * (power-on, ATR validation, protocol selection, and parameter setup), and
 * retains `CcidCardTransport` natively. Subsequent card operations pass a null
 * block callback to dispatch onto this held session. [disconnect] powers off
 * and drops the native transport.
 */
internal object NativeCcidSession {
    fun connect(
        rawDescriptors: ByteArray,
        interfaceNumber: Int,
        alternateSetting: Int,
        bulkOutEndpoint: Int,
        bulkInEndpoint: Int,
        usbIo: CcidUsbHostIo,
    ): NativeCcidConnectResult {
        if (!NativeCore.isLoaded) {
            return NativeCcidConnectResult.BridgeError
        }
        return try {
            decodeConnectReply(
                ccidConnectNative(
                    rawDescriptors = rawDescriptors,
                    interfaceNumber = interfaceNumber,
                    alternateSetting = alternateSetting,
                    bulkOutEndpoint = bulkOutEndpoint,
                    bulkInEndpoint = bulkInEndpoint,
                    usbIo = usbIo,
                ),
            )
        } catch (_: LinkageError) {
            NativeCcidConnectResult.BridgeError
        } catch (_: RuntimeException) {
            NativeCcidConnectResult.BridgeError
        }
    }

    fun isCardPresent(): Boolean {
        if (!NativeCore.isLoaded) {
            return false
        }
        return try {
            ccidIsCardPresentNative()
        } catch (_: LinkageError) {
            false
        } catch (_: RuntimeException) {
            false
        }
    }

    fun disconnect() {
        if (!NativeCore.isLoaded) {
            return
        }
        try {
            ccidDisconnectNative()
        } catch (_: LinkageError) {
            // Best-effort teardown.
        } catch (_: RuntimeException) {
            // Best-effort teardown.
        }
    }

    internal fun decodeConnectReply(reply: ByteArray): NativeCcidConnectResult {
        if (reply.isEmpty()) {
            return NativeCcidConnectResult.BridgeError
        }
        return when (reply[TAG_OFFSET].toInt() and BYTE_MASK) {
            TAG_READY -> decodeReadyReply(reply)
            TAG_NO_CARD -> NativeCcidConnectResult.NoCard
            TAG_CARD_ERROR -> NativeCcidConnectResult.CardError
            TAG_DESCRIPTOR_ERROR -> NativeCcidConnectResult.DescriptorError
            TAG_TRANSPORT_ERROR -> NativeCcidConnectResult.TransportError
            else -> NativeCcidConnectResult.BridgeError
        }
    }

    private fun decodeReadyReply(reply: ByteArray): NativeCcidConnectResult {
        if (reply.size != READY_REPLY_LENGTH) {
            return NativeCcidConnectResult.BridgeError
        }
        val level =
            when (reply[EXCHANGE_LEVEL_OFFSET].toInt() and BYTE_MASK) {
                EXCHANGE_LEVEL_CHARACTER -> NativeCcidExchangeLevel.CHARACTER
                EXCHANGE_LEVEL_TPDU -> NativeCcidExchangeLevel.TPDU
                EXCHANGE_LEVEL_SHORT_APDU -> NativeCcidExchangeLevel.SHORT_APDU
                EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU -> NativeCcidExchangeLevel.SHORT_AND_EXTENDED_APDU
                else -> return NativeCcidConnectResult.BridgeError
            }
        val maximumMessageLength = readIntBigEndian(reply, MAX_MESSAGE_LENGTH_OFFSET)
        val features = readIntBigEndian(reply, FEATURES_OFFSET)
        return NativeCcidConnectResult.Ready(
            exchangeLevel = level,
            maximumMessageLength = maximumMessageLength,
            features = features,
        )
    }

    private fun readIntBigEndian(
        bytes: ByteArray,
        offset: Int,
    ): Int =
        ((bytes[offset].toInt() and BYTE_MASK) shl BYTE_3_SHIFT) or
            ((bytes[offset + BYTE_1_OFFSET].toInt() and BYTE_MASK) shl BYTE_2_SHIFT) or
            ((bytes[offset + BYTE_2_OFFSET].toInt() and BYTE_MASK) shl BYTE_1_SHIFT) or
            (bytes[offset + BYTE_3_OFFSET].toInt() and BYTE_MASK)

    @JvmStatic
    @Suppress("LongParameterList")
    private external fun ccidConnectNative(
        rawDescriptors: ByteArray,
        interfaceNumber: Int,
        alternateSetting: Int,
        bulkOutEndpoint: Int,
        bulkInEndpoint: Int,
        usbIo: Any,
    ): ByteArray

    @JvmStatic
    private external fun ccidDisconnectNative(): Int

    @JvmStatic
    private external fun ccidIsCardPresentNative(): Boolean

    private const val TAG_OFFSET = 0
    private const val EXCHANGE_LEVEL_OFFSET = 1
    private const val MAX_MESSAGE_LENGTH_OFFSET = 2
    private const val FEATURES_OFFSET = 6
    private const val READY_REPLY_LENGTH = 10
    private const val BYTE_MASK = 0xFF
    private const val BYTE_1_OFFSET = 1
    private const val BYTE_2_OFFSET = 2
    private const val BYTE_3_OFFSET = 3
    private const val BYTE_1_SHIFT = 8
    private const val BYTE_2_SHIFT = 16
    private const val BYTE_3_SHIFT = 24

    private const val TAG_READY = 1
    private const val TAG_NO_CARD = 2
    private const val TAG_CARD_ERROR = 3
    private const val TAG_DESCRIPTOR_ERROR = 4
    private const val TAG_TRANSPORT_ERROR = 5

    private const val EXCHANGE_LEVEL_CHARACTER = 0
    private const val EXCHANGE_LEVEL_TPDU = 1
    private const val EXCHANGE_LEVEL_SHORT_APDU = 2
    private const val EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU = 3
}
