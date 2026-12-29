// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import java.io.File

/** The NFC worker stages one pair. Forgetting the identity also cancels an outstanding write. */
internal class CitizenIssuerFiles(
    directory: File,
) {
    private val saved = File(directory, "nfc-citizen-issuers")
    private val pending = File(directory, "nfc-citizen-issuers.pending")
    private var active: Open? = null
    private var forgotten = false

    @Synchronized
    fun begin(): Open? {
        if (active != null || (pending.exists() && !pending.delete())) return null
        forgotten = false
        return Open().also { active = it }
    }

    @Synchronized
    fun forget() {
        forgotten = true
        saved.delete()
        pending.delete()
    }

    inner class Open internal constructor() {
        val path = saved.absolutePath.encodeToByteArray()

        fun finish(accepted: Boolean) {
            synchronized(this@CitizenIssuerFiles) {
                if (active !== this) return
                active = null
                if (!accepted || forgotten || !pending.renameTo(saved)) pending.delete()
            }
        }
    }
}
