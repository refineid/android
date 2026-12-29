// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import fi.refineid.android.core.TravelObserver
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Home-screen progress is independent of reader state, card registration and RAPP status. */
internal class NfcIdentityProgress {
    enum class Priority { USB, DOCUMENT, REMOTE_TAP }

    class Display(
        val percent: Int,
        val passive: Boolean,
    ) {
        val complete get() = percent == TravelObserver.FULL_PERCENT
    }

    private val current = MutableStateFlow<Display?>(null)
    val display = current.asStateFlow()
    private var active: Read? = null
    private val priorities = mutableSetOf<Priority>()
    private var passiveGeneration = 0L

    /** An explicit operation owns the row even before it reports its first byte. */
    @Synchronized
    fun prioritize(
        priority: Priority,
        enabled: Boolean,
    ) {
        if (enabled) {
            if (priorities.add(priority)) cancelPassive()
        } else {
            priorities.remove(priority)
        }
    }

    @Synchronized
    fun cancelPassive() {
        if (current.value?.passive == true) clear() else passiveGeneration++
    }

    /** Decide eligibility at discovery. Queued work cannot outlive an intervening operation. */
    @Synchronized
    fun passiveTap(live: () -> Boolean): (() -> Read?)? {
        if (priorities.isNotEmpty() || !live()) return null
        val generation = passiveGeneration
        return { begin(passive = true) { generation == passiveGeneration && live() } }
    }

    /** A later tap or cancellation always supersedes outstanding callbacks. */
    fun begin(live: () -> Boolean): Read? = begin(passive = false, live = live)

    @Synchronized
    private fun begin(
        passive: Boolean,
        live: () -> Boolean,
    ): Read? {
        if (!live()) return null
        val read = Read(passive, live)
        active = read
        current.value = Display(0, passive)
        return read
    }

    inner class Read(
        private val passive: Boolean,
        private val live: () -> Boolean,
    ) {
        /** Foreground passports use DG1 and EF.SOD progress from the travel reader. */
        fun passportObserver() =
            TravelObserver(live) { accepted, total ->
                accept(accepted, total)
                live()
            }

        fun accept(
            accepted: Int,
            total: Int,
        ) {
            if (total <= 0 || accepted !in 0..total) return
            val percent = (accepted.toLong() * TravelObserver.FULL_PERCENT / total).toInt()
            val next = percent.coerceAtMost(TravelObserver.FULL_PERCENT - 1)
            synchronized(this@NfcIdentityProgress) {
                if (active !== this) return
                if (!live()) return clear()
                if (next > (current.value?.percent ?: 0)) current.value = Display(next, passive)
            }
        }

        /** Only a successful, verified document can complete the meter. */
        fun finish(success: Boolean) {
            synchronized(this@NfcIdentityProgress) {
                if (active !== this) return
                active = null
                current.value = if (success && live()) Display(TravelObserver.FULL_PERCENT, passive) else null
            }
        }
    }

    fun rendered(frame: Display) {
        if (frame.complete) current.compareAndSet(frame, null)
    }

    @Synchronized
    fun clear() {
        passiveGeneration++
        active = null
        current.value = null
    }
}
