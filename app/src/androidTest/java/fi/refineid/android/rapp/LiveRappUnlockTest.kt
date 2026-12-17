// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import android.app.Notification
import android.app.NotificationManager
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import fi.refineid.android.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.refineid_rapp.RappProgressEvent

/** Lock the phone, let the login expire, then unlock when the signature request appears. */
@RunWith(AndroidJUnit4::class)
internal class LiveRappUnlockTest {
    private companion object {
        const val REQUESTER = "Test computer"
        const val REQUEST_ID = "test-request"
        const val HOLDER_WAIT_MS = 120_000L
        const val LOGIN_WAIT_MS = 10_000L
        const val POLL_MS = 100L
    }

    @Test
    fun lockedLoginExpiresAndSignatureResumesOnUnlock() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("liveRappUnlock") == "true")
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val guard = AndroidRappKeyguard(context)
        val inbox = RappAuthorizationInbox(context)
        val manager = checkNotNull(context.getSystemService(NotificationManager::class.java))
        val progress = mutableListOf<RappProgressEvent>()
        val shown = mutableListOf<RappAuthAction>()

        fun notification() =
            manager.activeNotifications.firstOrNull { it.id == RappNotificationManager.NOTIFICATION_ID }

        suspend fun waitForUnlock(
            action: RappAuthAction,
            text: String,
        ): Boolean =
            RappUnlockGate.awaitUnlocked(
                guard,
                action,
                progress = { progress.add(it) },
                tell = { pending ->
                    withContext(Dispatchers.Main) { inbox.showUnlockWait(REQUEST_ID, REQUESTER, pending) }
                    while (notification() == null) delay(POLL_MS)
                    val extras = checkNotNull(notification()).notification.extras
                    val title = context.getString(R.string.remote_unlock_title)
                    assertEquals(title, extras.getCharSequence(Notification.EXTRA_TITLE)?.toString())
                    assertEquals(text, extras.getCharSequence(Notification.EXTRA_TEXT)?.toString())
                    assertTrue(guard.isLocked)
                    shown.add(pending)
                },
                withdraw = {
                    withContext(NonCancellable + Dispatchers.Main) { inbox.dismiss(REQUEST_ID) }
                },
            )

        runBlocking {
            withTimeout(HOLDER_WAIT_MS) {
                while (!guard.isLocked) delay(POLL_MS)
                assertNull(notification())
                val login = context.getString(R.string.remote_authentication_request, REQUESTER)
                val signature = context.getString(R.string.remote_signature_request, REQUESTER)
                assertNull(withTimeoutOrNull(LOGIN_WAIT_MS) { waitForUnlock(RappAuthAction.BROWSER_AUTH, login) })
                assertTrue(guard.isLocked)
                while (notification() != null) delay(POLL_MS)
                assertTrue(waitForUnlock(RappAuthAction.DOCUMENT_SIGN, signature))
                assertFalse(guard.isLocked)
                while (notification() != null) delay(POLL_MS)
                assertEquals(listOf(RappAuthAction.BROWSER_AUTH, RappAuthAction.DOCUMENT_SIGN), shown)
                val waiting = RappProgressEvent.WAITING_FOR_UNLOCK
                assertEquals(listOf(waiting, waiting), progress)
            }
        }
    }
}
