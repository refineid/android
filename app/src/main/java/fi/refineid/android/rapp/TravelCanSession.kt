// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult

/** One standalone document in one foreground RAPP session. Never holds a result or an approval between reads. */
internal class TravelCanSession {
    private var owner: TravelApproval? = null
    private var insertion: RappCardLifetime.Insertion? = null
    private var document: TravelResult.Binding? = null
    private var entry: CanSubmission? = null
    private var pending: CanSubmission? = null

    /** A new details scan selects a new document. Only bound image requests can continue this one. */
    @Synchronized
    fun begin(
        request: TravelApproval,
        source: RappCardLifetime.Insertion,
    ) {
        val fields = request.fields
        val bound = request.identity == null && fields.mask and TravelFields.BINDING == TravelFields.BINDING
        val followUp =
            bound && fields.mask and TravelFields.DETAILS == TravelFields.BINDING &&
                (fields.portrait || fields.signature)
        if (!followUp || insertion !== source || owner != null) clear()
        owner = request
        insertion = if (bound) source else null
    }

    @Synchronized
    fun available(request: TravelApproval): Boolean =
        owner === request && pending == null && document != null && entry != null

    /** Called only after approval. A lost checkout must never fall back to a registered card's CAN. */
    @Synchronized
    fun checkout(
        request: TravelApproval,
        submitted: CanSubmission?,
    ): CanSubmission? {
        if (owner !== request || pending != null || !request.active || !request.approved) return null
        if (submitted != null) {
            if (entry != null) return null
            if (insertion == null) return submitted.also { pending = it }
            entry = submitted
        }
        return entry?.copy()?.also { pending = it }
    }

    /** Compare only the three fields the holder agreed to share, from the fresh verified DG1. */
    @Synchronized
    fun accepts(
        request: TravelApproval,
        read: TravelResult,
    ): Boolean {
        if (owner !== request || !request.approved) return false
        if (entry == null) return true
        if (pending == null) return false
        document?.let { return it.matches(read) }
        document = read.binding() ?: return false
        return true
    }

    @Synchronized
    fun end(
        request: TravelApproval,
        delivered: Boolean,
    ) {
        if (owner !== request) return
        if (!delivered || pending == null || document == null) return clear()
        owner = null
        pending?.close()
        pending = null
    }

    /** Retire an approved read even if its result is already queued for delivery. */
    fun background() {
        val request = synchronized(this) { owner.also { clear() } }
        // A transport abort may re-enter the dispatcher. Do it outside the monitor.
        request?.revoke()
    }

    @Synchronized
    fun clear() {
        owner = null
        insertion = null
        document = null
        pending?.close()
        pending = null
        entry?.close()
        entry = null
    }
}
