// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import fi.refineid.android.diagnostics.AppTrace

internal data class CcidUsbEndpoints(
    val usbInterface: UsbInterface,
    val bulkIn: UsbEndpoint,
    val bulkOut: UsbEndpoint,
    val interruptIn: UsbEndpoint? = null,
)

internal object CcidUsbEndpointFinder {
    /**
     * Every CCID-class interface with a bulk pair, in descriptor order. A
     * multi-slot reader exposes one CCID interface per slot (a dual reader
     * typically lists the contactless PICC first, then the contact ICC,
     * then a SAM), so a session opener must probe each interface for a
     * card instead of assuming the first one owns the only slot.
     */
    fun findAll(device: UsbDevice): List<CcidUsbEndpoints> {
        val candidates = mutableListOf<CcidUsbEndpoints>()
        repeat(device.interfaceCount) { interfaceIndex ->
            val usbInterface = device.getInterface(interfaceIndex)
            if (usbInterface.interfaceClass != UsbConstants.USB_CLASS_CSCID) {
                return@repeat
            }

            var bulkIn: UsbEndpoint? = null
            var bulkOut: UsbEndpoint? = null
            var interruptIn: UsbEndpoint? = null
            repeat(usbInterface.endpointCount) { endpointIndex ->
                val endpoint = usbInterface.getEndpoint(endpointIndex)
                when (endpoint.type) {
                    UsbConstants.USB_ENDPOINT_XFER_BULK -> {
                        when (endpoint.direction) {
                            UsbConstants.USB_DIR_IN -> bulkIn = endpoint
                            UsbConstants.USB_DIR_OUT -> bulkOut = endpoint
                        }
                    }

                    UsbConstants.USB_ENDPOINT_XFER_INT -> {
                        if (endpoint.direction == UsbConstants.USB_DIR_IN) {
                            interruptIn = endpoint
                        }
                    }
                }
            }

            val foundIn = bulkIn
            val foundOut = bulkOut
            if (foundIn != null && foundOut != null) {
                candidates.add(
                    CcidUsbEndpoints(
                        usbInterface = usbInterface,
                        bulkIn = foundIn,
                        bulkOut = foundOut,
                        interruptIn = interruptIn,
                    ),
                )
            }
        }

        return candidates
    }
}

/**
 * How one host-to-reader bulk transfer ended. An outbound frame may carry a
 * credential, and the transport cannot tell which one does, so this outcome
 * stands in for every outbound byte count: a frame size would disclose the
 * credential length.
 */
internal enum class CcidBulkOutOutcome {
    COMPLETE,
    SHORT,
    FAILED,
    ;

    companion object {
        fun of(
            requested: Int,
            transferred: Int,
        ): CcidBulkOutOutcome =
            when {
                transferred < 0 -> FAILED
                transferred == requested -> COMPLETE
                else -> SHORT
            }
    }
}

/**
 * Thin Android USB Host I/O callback invoked by Rust `JniUsbHostTransport`
 * (`refineid_ccid::UsbHostTransport`).
 *
 * Outbound buffers are zeroized in `finally` in addition to native JNI cleanup
 * so transient credential bytes never linger on the JVM heap.
 */
internal class CcidUsbHostIo(
    private val connection: UsbDeviceConnection,
    private val endpoints: CcidUsbEndpoints,
) {
    @Suppress("unused") // Invoked via JNI from JniUsbHostTransport::bulk_out.
    fun bulkOut(
        endpoint: Int,
        data: ByteArray,
        timeoutMs: Int,
    ): Int {
        if (endpoint != endpoints.bulkOut.address) {
            data.fill(0)
            return TRANSFER_FAILED
        }
        return try {
            UsbContactlessProgress.sending()
            val transferred =
                try {
                    connection.bulkTransfer(
                        endpoints.bulkOut,
                        data,
                        0,
                        data.size,
                        timeoutMs,
                    )
                } catch (_: SecurityException) {
                    TRANSFER_FAILED
                }
            AppTrace.ccidBulkOut(
                CcidBulkOutOutcome.of(
                    requested = data.size,
                    transferred = transferred,
                ),
            )
            transferred
        } finally {
            data.fill(0)
        }
    }

    // The capacity is the fixed response buffer. The count is a reader
    // response frame: the card answers a credential command with a status
    // word and no data derived from the credential, so the inbound size
    // does not depend on the credential length.
    @Suppress("unused") // Invoked via JNI from JniUsbHostTransport::bulk_in.
    fun bulkIn(
        endpoint: Int,
        buffer: ByteArray,
        timeoutMs: Int,
    ): Int {
        if (endpoint != endpoints.bulkIn.address) {
            return TRANSFER_FAILED
        }
        return try {
            connection.bulkTransfer(
                endpoints.bulkIn,
                buffer,
                0,
                buffer.size,
                timeoutMs,
            )
        } catch (_: SecurityException) {
            TRANSFER_FAILED
        }.also { transferred ->
            if (transferred > 0) UsbContactlessProgress.received()
            AppTrace.ccidBulkIn(
                capacity = buffer.size,
                transferred = transferred,
            )
        }
    }

    @Suppress("unused", "LongParameterList") // Invoked via JNI from JniUsbHostTransport::control_transfer.
    fun controlTransfer(
        requestType: Int,
        request: Int,
        value: Int,
        index: Int,
        data: ByteArray,
        timeoutMs: Int,
    ): Int =
        try {
            connection.controlTransfer(
                requestType,
                request,
                value,
                index,
                if (data.isEmpty()) null else data,
                data.size,
                timeoutMs,
            )
        } catch (_: SecurityException) {
            TRANSFER_FAILED
        }

    private companion object {
        const val TRANSFER_FAILED = -1
    }
}
