// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.NativePin1Preflight
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.attemptsLeft
import kotlinx.coroutines.withTimeoutOrNull

/** Bind both reads and all later credential commands to the same insertion and cache state. */
internal class RappPin1Attempt(
    private val custody: RappPin1Custody,
    val source: RappPin1Requester,
    private val current: () -> Boolean,
) {
    var lease = custody.lease
        private set

    fun live(): Boolean = current() && custody.lease === lease

    fun commandAllowed(locked: Boolean): Boolean = !locked && live()

    /** Only the watch attached by the actual NFC signing operation can authorize reuse. */
    fun continuous(nfcPresence: (() -> Boolean)?): Boolean =
        when (val route = source.insertion.route) {
            is RappCardRoute.Usb -> route.ready
            is RappCardRoute.Nfc -> nfcPresence?.invoke() == true
        }

    /** A lock between VERIFY and signing waits under the original deadline. Only safe reads repeat. */
    suspend fun readyToSign(
        deadline: ULong,
        now: () -> ULong,
        locked: () -> Boolean,
        unlock: suspend () -> Unit,
        recheck: suspend () -> Boolean,
    ): Boolean {
        val started = now()
        if (started >= deadline || !live()) return false
        if (!locked()) return true
        return withTimeoutOrNull((deadline - started).toLong()) {
            do {
                unlock()
                if (now() >= deadline || !live() || !recheck()) return@withTimeoutOrNull false
                if (now() >= deadline || !live()) return@withTimeoutOrNull false
            } while (locked())
            true
        } == true
    }

    /** A later lock does not cancel the result of a command already sent while unlocked. */
    fun mayComplete(
        held: Boolean,
        nfcPresence: (() -> Boolean)?,
    ): Boolean = live() && (!held || continuous(nfcPresence))

    /** A terminal failure or a failed transport write ends this checkout, never its replacement. */
    fun queued(sent: RappBridgeOutcome?): Boolean {
        if (sent is RappBridgeOutcome.Send && sent.close == null && sent.interrupted == null) return true
        custody.invalidate(lease)
        return false
    }

    class Observation(
        val identity: AuthenticationCardIdentity,
        val attempts: PinRetries?,
        val retention: Pin1Retention?,
    )

    /** Never carry a failing counter observation through a wait for unlock. */
    suspend fun read(
        expected: AuthenticationCardIdentity?,
        held: Boolean,
        identity: suspend () -> AuthenticationCardIdentity?,
        preflight: suspend () -> NativePin1Preflight?,
        fallback: suspend () -> PinRetries?,
        unlock: suspend () -> Boolean,
    ): Observation? {
        var card = expected
        var retain = true
        while (live()) {
            val seen = identity() ?: return null
            if (!live() || (card != null && seen != card)) return null
            card = seen
            val state = preflight()
            if (!live()) return null
            val retention = Pin1Retention.fromPreflight(seen, state)
            val attempts = state?.attemptsLeft()
            if (retention == null) {
                val next = custody.invalidate(lease)
                if (held) return Observation(seen, attempts, null)
                if (lease != null && next == null) return null
                lease = next
                retain = false
            }
            val count = if (state == null && !held) fallback() else attempts
            if (!live()) return null
            if (!unlock()) {
                return Observation(seen, count, retention.takeIf { retain }).takeIf { live() }
            }
        }
        return null
    }
}
