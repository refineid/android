// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** Bound only for the synchronous JNI call on this card's serial executor. */
internal object WebEidCommandGuard {
    private val current = ThreadLocal<() -> Boolean>()

    @JvmStatic
    fun isLive(): Boolean = current.get()?.invoke() == true

    fun <T> during(
        mode: AuthenticationSigningInputMode,
        live: () -> Boolean,
        operation: () -> T,
    ): T {
        if (mode != AuthenticationSigningInputMode.WEB_EID) return operation()
        check(current.get() == null)
        current.set(live)
        return try {
            operation()
        } finally {
            current.remove()
        }
    }
}
