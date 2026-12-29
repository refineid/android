// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import fi.refineid.android.core.TravelObserver

/**
 * One reader worker runs each card operation and all of its JNI callbacks synchronously.
 * Bind the display to that scope only. A cache hit never reaches the wire or starts a meter.
 */
internal class NfcOperationProgress(
    private val visible: () -> Boolean = { true },
) {
    enum class Work { PROBE, OPEN, SESSION }

    val frames = NfcIdentityProgress()

    @Volatile
    private var generation = Any()

    fun clear() {
        generation = Any()
        frames.clear()
    }

    fun <T> observe(
        work: Work,
        succeeded: (T) -> Boolean,
        action: () -> T,
    ): T = observeWhile(work, { true }, succeeded, action)

    fun <T> observeWhile(
        work: Work,
        current: () -> Boolean,
        succeeded: (T) -> Boolean,
        action: () -> T,
    ): T {
        val transfer = start(work, current)
        var success = false
        try {
            val result = action()
            success = succeeded(result)
            return result
        } finally {
            transfer.finish(success)
        }
    }

    fun start(
        work: Work,
        valid: () -> Boolean = { true },
    ): Transfer {
        val owner = generation
        val transfer = Transfer(work, current.get()) { generation === owner && visible() && valid() }
        current.set(transfer)
        return transfer
    }

    inner class Transfer(
        private val work: Work,
        private val previous: Transfer?,
        private val live: () -> Boolean,
    ) {
        private var read: NfcIdentityProgress.Read? = null
        private var rounds = 0
        private var finished = false

        @Volatile
        private var cancelled = false

        @Synchronized
        fun sending() {
            if (!cancelled && !finished && read == null) read = frames.begin { !cancelled && live() }
        }

        /** A caller may stop waiting while the reader worker still owns the wire. */
        @Synchronized
        fun cancelDisplay() {
            cancelled = true
            read?.finish(false)
        }

        /**
         * A probe has two milestones, a reply and a usable result. For a channel open,
         * the first half covers contact and the four GENERAL AUTHENTICATE rounds in
         * Core's pace/handshake/protocol.rs. The second covers the actual certificate
         * transfer, or a protected exchange and the checked operation result.
         */
        fun reply(
            publicClass: Int?,
            publicInstruction: Int?,
            successfulStatus: Boolean,
        ) {
            val meter = read ?: return
            if (work == Work.PROBE) return meter.accept(1, HALVES)
            if (publicInstruction == GENERAL_AUTHENTICATE && successfulStatus && rounds < PACE_ROUNDS) {
                val expectedClass = if (rounds == PACE_ROUNDS - 1) PLAIN else CHAINED
                if (publicClass == expectedClass) rounds++
            }
            meter.accept(1 + rounds, HALVES * (1 + PACE_ROUNDS))
            if (work == Work.SESSION && successfulStatus && (publicClass == PROTECTED || publicClass == null)) {
                meter.accept(PROTECTED_STAGE, SESSION_STAGES)
            }
        }

        /** USB supplies only the fact that a reply arrived. */
        fun receivedUsbFrame() {
            read?.accept(1, HALVES)
        }

        fun bytes(
            accepted: Int,
            total: Int,
        ) {
            if (total <= 0 || accepted !in 0..total) return
            val fraction = accepted.toLong() * TravelObserver.FULL_PERCENT / total
            read?.accept(TravelObserver.FULL_PERCENT + fraction.toInt(), HALVES * TravelObserver.FULL_PERCENT)
        }

        @Synchronized
        fun finish(success: Boolean) {
            if (finished) return
            finished = true
            if (previous == null) current.remove() else current.set(previous)
            read?.finish(success)
        }
    }

    companion object {
        private const val HALVES = 2
        private const val PACE_ROUNDS = 4
        private const val GENERAL_AUTHENTICATE = 0x86
        private const val CHAINED = 0x10
        private const val PLAIN = 0x00
        private const val PROTECTED = 0x0C
        private const val PROTECTED_STAGE = 3
        private const val SESSION_STAGES = 4
        private val current = ThreadLocal<Transfer>()

        fun onWorker(): Transfer? = current.get()
    }
}
