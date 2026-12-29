// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import kotlinx.coroutines.CompletableDeferred
import java.util.concurrent.atomic.AtomicBoolean

/** One travel operation on an authenticated session. Only the live dispatcher can release the read. */
internal class TravelApproval(
    val requestId: String,
    val requester: String,
    val identity: AuthenticationCardIdentity?,
    val fields: TravelFields,
    val shown: () -> Unit,
    approve: suspend () -> Boolean,
    progress: (Int, Int) -> Boolean,
    val authorized: () -> Boolean = { true },
    val waiting: (Boolean) -> Boolean = { true },
    val access: TravelCanSession = TravelCanSession(),
    private val complete: (TravelResult?) -> Unit,
) {
    /** An independent NFC scan never follows a borrowed or retained document entry across registrations. */
    @Volatile
    var requiresRegistration = identity != null
        private set

    @Volatile
    var fromOpenDocument = false
        private set

    fun bindToRegistration(openDocument: Boolean = false) {
        requiresRegistration = true
        if (openDocument) fromOpenDocument = true
    }

    private val authorize = approve
    private val report = progress
    private val revoked = AtomicBoolean()
    private val withdrawal = CompletableDeferred<Unit>()

    @Volatile
    private var completeCount: Int? = null

    @Volatile
    var images: TravelImageConsent? = null

    @Volatile
    private var pending: TravelDelivery? = null

    @Volatile
    var approved = false
        private set

    suspend fun approve(): Boolean {
        if (!active || !access.permitted(this)) return false
        approved = authorize() && active && access.permitted(this)
        return approved
    }

    fun progress(
        accepted: Int,
        total: Int,
    ): Boolean {
        if (!report(accepted, total)) return false
        if (accepted == total && total > 0) completeCount = total
        return true
    }

    /** The open passport authorizes standalone reads on this authenticated connection. */
    suspend fun sharePassport(
        registration: Long,
        passport: TravelResult,
        onSelected: () -> Unit,
    ): Boolean = identity == null && shareDocument(RappCardRoute.Nfc(registration), passport, onSelected)

    /** Card details never supply a standalone request. */
    suspend fun shareCard(
        route: RappCardRoute,
        card: TravelResult,
        onSelected: () -> Unit,
    ): Boolean = identity != null && shareDocument(route, card, onSelected)

    private suspend fun shareDocument(
        route: RappCardRoute,
        document: TravelResult,
        onSelected: () -> Unit,
    ): Boolean {
        val total = document.verifiedCount ?: return false
        val result = access.selectDocument(this, route, document) ?: return false
        var handedOff = false
        try {
            onSelected()
            if (!authorized()) return true
            shown()
            if (!approve() || !authorized() || !progress(total, total) || !authorized()) return true
            handedOff = finish(result)
        } finally {
            if (!handedOff) {
                result.close()
                revoke()
            }
        }
        return true
    }

    /** A hit consumes this request even if reporting fails. Never fall back to another read on failure. */
    fun reuseImage(onComplete: () -> Unit): Boolean {
        if (!active || !approved || !authorized()) return false
        val (image, total) = access.copyImage(this) ?: return false
        var completed = false
        try {
            if (progress(total, total) && active && authorized()) {
                onComplete()
                finish(image)
            } else {
                image.close()
                finish(null)
            }
            completed = true
        } finally {
            if (!completed) {
                image.close()
                revoke()
            }
        }
        return true
    }

    /** Register before enqueueing so even a writer that starts immediately can be aborted. */
    fun prepareDelivery(): TravelDelivery {
        val delivery = TravelDelivery { active && authorized() }
        pending = delivery
        if (!active) delivery.cancel()
        return delivery
    }

    @Volatile
    private var withdrawn = false

    @Volatile
    private var invalid = false

    fun validationFailed() {
        invalid = true
        access.end(this, delivered = false)
    }

    /** Stop the scan immediately. Only the serialized status report may release the worker. */
    fun withdraw() {
        withdrawn = true
        revoked.set(true)
        access.end(this, delivered = false)
        pending?.cancel()
    }

    fun reported() {
        if (withdrawn && withdrawal.complete(Unit)) complete(null)
    }

    suspend fun failure(): RappCardFailure =
        when {
            withdrawn -> {
                withdrawal.await()
                RappCardFailure.CARD_ERROR
            }

            invalid -> {
                RappCardFailure.OPERATION_FAILED
            }

            !active -> {
                RappCardFailure.USER_CANCELLED
            }

            else -> {
                RappCardFailure.CARD_ERROR
            }
        }

    val active: Boolean get() = !revoked.get()

    /** A request may wait in a notification. An approved read requires the foreground. */
    fun liveIn(foreground: Boolean): Boolean = active && (!approved || foreground) && access.permitted(this)

    fun finish(result: TravelResult?): Boolean {
        if (!active) {
            result?.close()
            return false
        }
        if (result != null && !access.accepts(this, result)) {
            result.close()
            validationFailed()
            complete(null)
            return false
        }
        if (result == null) access.end(this, delivered = false)
        complete(result)
        return result != null
    }

    /** Terminal delivery retires the approval before normal UI dismissal. */
    fun delivered(
        success: Boolean = true,
        read: TravelResult? = null,
    ) {
        pending = null
        val released = success && approved && authorized()
        if (revoked.compareAndSet(false, true)) access.end(this, released, read, completeCount)
    }

    fun revoke() {
        if (revoked.compareAndSet(false, true)) {
            access.end(this, delivered = false)
            pending?.cancel()
            complete(null)
        }
    }
}
