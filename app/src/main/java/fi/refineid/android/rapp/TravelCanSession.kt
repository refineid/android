// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult

/** Foreground travel decisions and NFC access. USB access belongs to the reader. */
internal class TravelCanSession {
    private var images: TravelImageConsent.Grant? = null
    private var owner: TravelApproval? = null
    private var insertion: RappCardLifetime.Insertion? = null
    private var document: TravelResult.Binding? = null
    private var entry: CanSubmission? = null
    private var pending: CanSubmission? = null
    private var borrowed: CanSubmission? = null

    /** Standalone NFC reads can continue only when all three document identifiers are requested. */
    @Synchronized
    fun begin(
        request: TravelApproval,
        source: RappCardLifetime.Insertion,
        connection: TravelConnection? = null,
    ) {
        // Consume once. A failed operation or a different decision never restores a prior grant.
        val previous = images.takeIf { owner == null }
        images = null
        if (connection != null && source.route is RappCardRoute.Usb) {
            request.images = TravelImageConsent(connection, source, request.identity, request.fields, previous)
        }
        val bound =
            source.route is RappCardRoute.Nfc && request.identity == null &&
                request.fields.mask and TravelFields.BINDING == TravelFields.BINDING
        if (!bound || insertion !== source || owner != null) clear()
        owner = request
        insertion = if (bound) source else null
    }

    @Synchronized
    fun permitted(request: TravelApproval): Boolean {
        val consent = request.images ?: return true
        return owner === request && consent.live()
    }

    /** Borrow from a still-open local passport. Only checkout after explicit approval takes a copy. */
    @Synchronized
    fun usePassport(
        request: TravelApproval,
        passport: TravelResult,
        access: CanSubmission,
        registration: Long,
    ): Boolean {
        if (owner !== request || request.approved || !request.active) return false
        if (insertion?.route != RappCardRoute.Nfc(registration)) return false
        val binding = passport.binding() ?: return false
        entry?.close()
        entry = null
        borrowed = access
        document = binding
        return true
    }

    @Synchronized
    fun available(request: TravelApproval): Boolean =
        owner === request && pending == null && document != null && (borrowed != null || entry != null)

    /** Called only after approval. A lost checkout must never fall back to a registered card's CAN. */
    @Synchronized
    fun checkout(
        request: TravelApproval,
        submitted: CanSubmission?,
    ): CanSubmission? {
        if (owner !== request || pending != null || !request.active || !request.approved) return null
        val local = borrowed
        if (local != null) {
            if (submitted != null) return null
            return local.copyBytes()?.let(CanSubmission::fromOwnedBytes)?.also { pending = it }
        }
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
        if (owner !== request || !request.approved || request.images?.accepts(read) == false) return false
        if (entry == null && borrowed == null) return insertion == null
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
        if (!delivered) return clear()
        if (request.images != null) {
            clear()
            images = request.images?.delivered()
            return
        }
        if (pending == null || document == null || borrowed != null) return clear()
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
        images = null
        owner = null
        insertion = null
        document = null
        borrowed = null
        pending?.close()
        pending = null
        entry?.close()
        entry = null
    }
}
