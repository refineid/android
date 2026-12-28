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
    val approve: suspend () -> Boolean,
    val progress: (Int, Int) -> Boolean,
    val authorized: () -> Boolean = { true },
    val waiting: (Boolean) -> Boolean = { true },
    private val complete: (TravelResult?) -> Unit,
) {
    private val revoked = AtomicBoolean()
    private val withdrawal = CompletableDeferred<Unit>()

    @Volatile
    private var pending: TravelDelivery? = null

    /** Bind the one pending transport write to this decision. */
    suspend fun deliver(delivery: TravelDelivery): Boolean {
        pending = delivery
        try {
            return delivery.await()
        } finally {
            pending = null
        }
    }

    @Volatile
    private var withdrawn = false

    @Volatile
    private var invalid = false

    fun validationFailed() {
        invalid = true
    }

    /** Stop the scan immediately. Only the serialized status report may release the worker. */
    fun withdraw() {
        withdrawn = true
        revoked.set(true)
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

    fun finish(result: TravelResult?) {
        if (active) complete(result) else result?.close()
    }

    fun revoke() {
        if (revoked.compareAndSet(false, true)) {
            pending?.cancel()
            complete(null)
        }
    }
}
