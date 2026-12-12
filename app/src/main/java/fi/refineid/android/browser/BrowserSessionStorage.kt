// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
package fi.refineid.android.browser

import android.webkit.CookieManager
import android.webkit.WebStorage

/**
 * Clears in-app WebView cookies and web storage whenever a card leaves,
 * changes, or the holder forgets their identity (`security-review#84` A21).
 */
internal object BrowserSessionStorage {
    @Volatile
    internal var clearHookForTesting: (() -> Unit)? = null

    fun clear() {
        val hook = clearHookForTesting
        if (hook != null) {
            hook()
            return
        }
        try {
            val cookies = CookieManager.getInstance()
            cookies.removeAllCookies(null)
            cookies.flush()
        } catch (_: RuntimeException) {
            // WebView provider unavailable (for example, headless tests or disabled WebView).
        } catch (_: LinkageError) {
            // JVM unit test runtime without Android WebView implementation.
        }
        try {
            WebStorage.getInstance().deleteAllData()
        } catch (_: RuntimeException) {
            // WebView provider unavailable.
        } catch (_: LinkageError) {
            // JVM unit test runtime without Android WebView implementation.
        }
    }
}
