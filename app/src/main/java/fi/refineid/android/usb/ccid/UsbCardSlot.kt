// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.usb.ccid

/** One USB session. Only a working removal interrupt can support reuse between operations. */
internal class UsbCardSlot(
    monitored: Boolean,
    private val invalidatePin: () -> Unit,
    private val inserted: () -> Boolean,
) {
    @Volatile
    private var insertion: Any? = Any()

    val travel = UsbTravelAccess(monitored) { insertion != null && inserted() }

    val continuous: Boolean get() = insertion != null && travel.monitorsRemoval && inserted()

    /** A fresh PIN is permitted on a polling reader. Bind even that attempt before any preflight reads. */
    fun capture(): () -> Boolean {
        val token = insertion
        return { token != null && insertion === token && inserted() }
    }

    /** Initial insertion and a coalesced swap can both report changed and present. Never reopen in a loop. */
    @Synchronized
    fun changed() {
        if (insertion == null) return
        // Make both checkouts unusable before either cache can block on a caller.
        insertion = null
        invalidatePin()
        travel.clear()
        insertion = Any()
    }

    @Synchronized
    fun monitoringLost() {
        if (insertion == null) return
        insertion = null
        invalidatePin()
        travel.monitoringLost()
        insertion = Any()
    }

    @Synchronized
    fun retire() {
        if (insertion == null) return
        insertion = null
        invalidatePin()
        travel.clear()
    }
}
