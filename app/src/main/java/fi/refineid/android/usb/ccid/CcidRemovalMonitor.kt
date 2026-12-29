// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbRequest
import java.nio.ByteBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeoutException
import kotlin.concurrent.thread

/** One async interrupt request. All other transfers on this connection use synchronous bulk I/O. */
internal class CcidRemovalMonitor(
    private val connection: UsbDeviceConnection,
    private val endpoint: UsbEndpoint,
    private val onRemoved: () -> Unit,
) : AutoCloseable {
    val changes = CcidSlotObservation()
    private val request = UsbRequest()
    private val buffer = ByteBuffer.allocateDirect(endpoint.maxPacketSize.coerceAtLeast(MINIMUM_PACKET_SIZE))
    private val ready = CountDownLatch(1)

    @Volatile
    private var stopping = false
    private var released = false
    private var worker: Thread? = null

    /** Establish the queue before the reader publishes its first reusable checkout. */
    fun start() {
        try {
            if (request.initialize(connection, endpoint) && request.queue(buffer)) {
                worker = thread(name = "refineid-ccid-interrupt", isDaemon = true) { listen() }
                // On the USB worker, drain the initial insertion report before auto-opening
                // the card. A later change is always treated as a possible replacement.
                ready.await()
            }
        } catch (_: InterruptedException) {
            close()
            changes.record(CcidSlotEvent.LOST)
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // The session remains usable for one-shot reads with polling.
        } finally {
            if (worker == null) release(failed = true)
        }
    }

    private fun listen() {
        var removed = false
        try {
            while (!stopping) {
                val event =
                    CcidSlotEvent.await(buffer, { !stopping }, ready::countDown) {
                        val wait = if (ready.count != 0L) INITIAL_WAIT_MILLISECONDS else WAIT_MILLISECONDS
                        connection.requestWait(wait) === request
                    }
                if (stopping) return
                when (event) {
                    CcidSlotEvent.UNCHANGED -> {
                        // Keep the existing checkout and requeue the interrupt below.
                    }

                    CcidSlotEvent.CHANGED -> {
                        changes.record(event, established = ready.count == 0L)
                    }

                    CcidSlotEvent.REMOVED -> {
                        removed = true
                        onRemoved()
                        changes.record(event)
                        return
                    }

                    CcidSlotEvent.LOST -> {
                        return
                    }
                }
                buffer.clear()
                if (stopping || !request.queue(buffer)) return
                ready.countDown()
            }
        } catch (_: Exception) {
            // A failed wait or queue ends continuity, even if the device remains attached.
        } finally {
            try {
                release(failed = !stopping && !removed)
            } finally {
                ready.countDown()
            }
        }
    }

    @Synchronized
    private fun release(failed: Boolean) {
        released = true
        try {
            if (failed) changes.record(CcidSlotEvent.LOST)
        } finally {
            cancel()
            request.close()
        }
    }

    private fun cancel() {
        try {
            request.cancel()
        } catch (_: IllegalStateException) {
            // No pending transfer after a failed initialize or completed request.
        }
    }

    /** Join before the owner can release the USB interface or start another wait on this connection. */
    override fun close() {
        synchronized(this) {
            stopping = true
            if (!released) cancel()
        }
        val listener = worker ?: return
        var interrupted = false
        while (listener.isAlive) {
            try {
                listener.join()
            } catch (_: InterruptedException) {
                interrupted = true
            }
        }
        if (interrupted) Thread.currentThread().interrupt()
    }

    private companion object {
        const val INITIAL_WAIT_MILLISECONDS = 32L
        const val WAIT_MILLISECONDS = 500L
        const val MINIMUM_PACKET_SIZE = 8
    }
}

/** Keep the first loss during preflight until the selected interface acquires its controller. */
internal class CcidSlotObservation {
    private var first: CcidSlotEvent? = null
    private var listener: ((CcidSlotEvent) -> Unit)? = null

    @Synchronized
    fun record(
        event: CcidSlotEvent,
        established: Boolean = true,
    ) {
        if (first != null || event == CcidSlotEvent.UNCHANGED) return
        if (!established && event == CcidSlotEvent.CHANGED) return
        first = event
        listener?.invoke(event)
    }

    @Synchronized
    fun observe(callback: (CcidSlotEvent) -> Unit) {
        check(listener == null)
        listener = callback
        first?.let(callback)
    }
}

/** CCID 1.1 section 6.3. Slot zero reports current presence and an independent change bit. */
internal enum class CcidSlotEvent {
    UNCHANGED,
    CHANGED,
    REMOVED,
    LOST,
    ;

    companion object {
        private const val NOTIFY_SLOT_CHANGE = 0x50
        private const val HARDWARE_ERROR = 0x51
        private const val PRESENT = 0x01
        private const val CHANGED_BIT = 0x02

        /** Only a timeout leaves the same transfer queued. A null or foreign completion is a loss. */
        fun await(
            buffer: ByteBuffer,
            active: () -> Boolean,
            onIdle: () -> Unit = {},
            completed: () -> Boolean,
        ): CcidSlotEvent {
            while (active()) {
                try {
                    if (!completed()) return LOST
                } catch (_: TimeoutException) {
                    onIdle()
                    continue
                }
                if (buffer.position() < 2) return LOST
                val slot = buffer.get(1).toInt()
                return when (buffer.get(0).toInt()) {
                    HARDWARE_ERROR -> {
                        REMOVED
                    }

                    NOTIFY_SLOT_CHANGE -> {
                        when {
                            slot and PRESENT == 0 -> REMOVED
                            slot and CHANGED_BIT != 0 -> CHANGED
                            else -> UNCHANGED
                        }
                    }

                    else -> {
                        LOST
                    }
                }
            }
            return LOST
        }
    }
}
