// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

/**
 * One uninterrupted ISO-DEP handle, from authentication through idle card presence.
 * The Android stack reports a new handle even when it re-polls the same document.
 * A registered certificate or a successful reconnection cannot establish continuity.
 */
internal class NfcPinPresence<Tag : Any>(
    private val connected: (Tag) -> Boolean,
    private val schedule: (Runnable) -> Unit,
    private val invalidate: () -> Unit,
) {
    private class Watch<Tag>(
        val tag: Tag,
    )

    private var discovered: Tag? = null
    private var discovery = Any()
    private var usbPresent = false

    @Volatile
    private var watch: Watch<Tag>? = null

    /** Invalidate before the reader queues adoption of the new handle. */
    @Synchronized
    fun discovered(tag: Tag?) {
        release()
        discovered = tag
        discovery = Any()
    }

    @Synchronized
    fun usbPresent(present: Boolean) {
        usbPresent = present
        if (present) release()
    }

    /** Bind reads to this discovery, including the time before the first VERIFY. */
    @Synchronized
    fun captureDiscovery(): () -> Boolean {
        val observed = discovery
        return { synchronized(this) { observed === discovery && discovered != null && !usbPresent } }
    }

    /** Capture on the signing executor. A one-shot operation can never inherit a later watch. */
    fun captureWatch(): () -> Boolean {
        val current = watch
        return { current != null && live(current) }
    }

    /** The worker is about to authenticate. A fresh PIN may open this handle for the first time. */
    @Synchronized
    fun begin(
        tag: Tag,
        keepsField: Boolean,
    ): Boolean {
        if (tag !== discovered || usbPresent) return false
        // One-shot authentication resets ISO-DEP before returning. It cannot retain a PIN.
        if (!keepsField) {
            release()
            return true
        }
        if (watch == null) {
            val current = Watch(tag)
            watch = current
            pollLater(current)
        }
        return true
    }

    /** Recheck before reuse and retention, including between scheduled idle checks. */
    fun live(): Boolean {
        return live(watch ?: return false)
    }

    private fun live(current: Watch<Tag>): Boolean {
        if (watch !== current) return false
        val reachable = tagReachable { connected(current.tag) }
        synchronized(this) {
            if (watch !== current) return false
            if (!reachable) release()
            return reachable
        }
    }

    private fun pollLater(current: Watch<Tag>) {
        schedule {
            if (live(current)) pollLater(current)
        }
    }

    @Synchronized
    fun release() {
        if (watch == null) return
        watch = null
        invalidate()
    }
}
