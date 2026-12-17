// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import android.app.KeyguardManager
import android.content.Context
import kotlinx.coroutines.delay

/** Read the showing keyguard, including swipe and trusted unlock, for the duration of a request. */
internal class AndroidRappKeyguard(
    context: Context,
) : RappKeyguard {
    private companion object {
        /** Bound unlock detection latency while a request is waiting, without waking a sleeping phone. */
        const val RECHECK_MS = 250L
    }

    private val keyguardManager = checkNotNull(context.getSystemService(KeyguardManager::class.java))

    override val isLocked: Boolean
        get() = keyguardManager.isKeyguardLocked

    override suspend fun awaitUnlocked() {
        while (isLocked) delay(RECHECK_MS)
    }
}
