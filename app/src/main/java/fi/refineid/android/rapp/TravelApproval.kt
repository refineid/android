// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import kotlinx.coroutines.CompletableDeferred
import java.util.concurrent.atomic.AtomicBoolean

/** One requesting session and one holder decision. Only the live dispatcher can release the read. */
internal class TravelApproval(
    val requestId: String,
    val requester: String,
    val identity: AuthenticationCardIdentity?,
    val fields: TravelFields,
    val shown: () -> Unit,
    approve: suspend () -> Boolean,
    val progress: (Int, Int) -> Boolean,
    val authorized: () -> Boolean = { true },
    val waiting: (Boolean) -> Boolean = { true },
    val access: TravelCanSession = TravelCanSession(),
    private val complete: (TravelResult?) -> Unit,
) {
    private val authorize = approve
    private val revoked = AtomicBoolean()
    private val withdrawal = CompletableDeferred<Unit>()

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
    fun delivered(success: Boolean = true) {
        pending = null
        val released = success && approved && authorized()
        if (revoked.compareAndSet(false, true)) access.end(this, delivered = released)
    }

    fun revoke() {
        if (revoked.compareAndSet(false, true)) {
            access.end(this, delivered = false)
            pending?.cancel()
            complete(null)
        }
    }
}
