// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

import fi.refineid.android.nfc.NfcOperationProgress

/**
 * Bound on the USB owner thread only after the opener identifies a contactless slot.
 * Wired sessions, slot polls and dedicated travel reads never install an observation.
 */
internal class UsbContactlessProgress {
    private var insertion: (() -> Boolean)? = null
    private var currentOperation: (() -> Boolean)? = null
    val worker = NfcOperationProgress { insertion?.invoke() == true && currentOperation?.invoke() != false }

    fun bind(current: () -> Boolean) {
        clear()
        insertion = current
    }

    fun unbind() {
        insertion = null
        clear()
    }

    /** Invalidate an in-flight observation immediately, even while the worker is in a bulk transfer. */
    fun clear() = worker.clear()

    /** A waiter can time out while the reader is still in a blocking USB exchange. */
    class Observation {
        private var cancelled = false
        private var transfer: NfcOperationProgress.Transfer? = null

        @Synchronized
        fun bind() {
            transfer = NfcOperationProgress.onWorker()
            if (cancelled) transfer?.cancelDisplay()
        }

        @Synchronized
        fun cancel() {
            cancelled = true
            transfer?.cancelDisplay()
        }
    }

    fun <T> observe(
        work: NfcOperationProgress.Work = NfcOperationProgress.Work.SESSION,
        live: (() -> Boolean)? = null,
        observation: Observation? = null,
        succeeded: (T) -> Boolean,
        action: () -> T,
    ): T {
        if (insertion == null) return action()
        currentOperation = live
        return try {
            worker.observe(work, succeeded) {
                observation?.bind()
                action()
            }
        } finally {
            currentOperation = null
        }
    }

    companion object {
        /** Outbound frames can contain credentials. No bytes or lengths enter the display. */
        fun sending() {
            NfcOperationProgress.onWorker()?.sending()
        }

        /** First inbound data is a milestone. Only Core knows the accepted certificate length. */
        fun received() {
            NfcOperationProgress.onWorker()?.receivedUsbFrame()
        }

        @JvmStatic
        fun readProgress(
            accepted: Int,
            total: Int,
        ) {
            NfcOperationProgress.onWorker()?.bytes(accepted, total)
        }
    }
}
