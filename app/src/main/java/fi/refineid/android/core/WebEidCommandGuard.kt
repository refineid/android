// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

/** Bound only for the synchronous JNI call on this card's serial executor. */
internal object WebEidCommandGuard {
    private class Permission(
        val held: Boolean,
        val live: () -> Boolean,
    )

    private val current = ThreadLocal<Permission>()

    @JvmStatic
    fun isHeld(): Boolean = current.get()?.held == true

    @JvmStatic
    fun isLive(): Boolean = current.get()?.live?.invoke() == true

    fun <T> during(
        mode: AuthenticationSigningInputMode,
        live: () -> Boolean,
        pin1: Pin1Submission,
        operation: () -> T,
    ): T {
        if (mode != AuthenticationSigningInputMode.WEB_EID && !pin1.isHeld) return operation()
        check(current.get() == null)
        current.set(Permission(pin1.isHeld) { live() && pin1.isLive() })
        return try {
            operation()
        } finally {
            current.remove()
        }
    }
}
