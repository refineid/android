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
    private var pairedSource: RappCardLifetime.Insertion? = null
    private var selected: TravelResult? = null

    /** Standalone NFC reads can continue only when all three document identifiers are requested. */
    @Synchronized
    fun begin(
        request: TravelApproval,
        source: RappCardLifetime.Insertion,
        connection: TravelConnection? = null,
    ) {
        val bound =
            source.route is RappCardRoute.Nfc && request.identity == null &&
                request.fields.mask and TravelFields.BINDING == TravelFields.BINDING
        if (connection != null && source.route is RappCardRoute.Usb) {
            val previous = images.takeIf { owner == null }
            val consent = TravelImageConsent(connection, source, request.identity, request.fields, previous)
            if (!consent.continuesGrant) clear()
            request.images = consent
        } else if (!bound || insertion !== source || owner != null) {
            clear()
        }
        if (bound && entry != null) request.bindToRegistration()
        pairedSource = source.takeIf { connection != null }
        owner = request
        insertion = if (bound) source else null
    }

    /** Keep a fresh standalone request, but never let its entry serve another registration. */
    @Synchronized
    fun keepStandaloneScan(): Boolean {
        if (owner?.requiresRegistration != false) return false
        insertion = null
        pairedSource = null
        return true
    }

    @Synchronized
    fun observeUsb(
        request: TravelApproval,
        generation: Int,
        cached: Boolean,
        monitored: Boolean,
        current: () -> Boolean,
    ) {
        if (owner !== request) return
        val consent = request.images ?: return
        consent.observe(generation, cached, monitored, current)
        if (!consent.covered) clearImages()
    }

    /** A lost interrupt listener or a forgotten CAN can leave the same reader and card route published. */
    fun checkAccess(report: RappCardReport? = null) {
        val request =
            synchronized(this) {
                val grant = images
                if (grant == null) {
                    if (insertion == null && pairedSource == null) return
                    if (report?.permits(owner?.identity) != false && owner?.images?.live() != false) return
                } else if (report?.permits(grant.identity) != false && grant.present()) {
                    return
                }
                owner.also { clear() }
            }
        // Abort a blocked writer immediately, outside the access monitor.
        request?.revoke()
    }

    @Synchronized
    fun copyImage(request: TravelApproval): Pair<TravelResult, Int>? {
        if (owner !== request || !request.active || !request.approved) return null
        val consent = request.images ?: return null
        if (!consent.covered || !consent.live()) return null
        return images?.copyImage(request.fields)
    }

    @Synchronized
    fun permitted(request: TravelApproval): Boolean {
        if (request.fromOpenDocument) return owner === request && selected != null && request.images?.live() != false
        val consent = request.images ?: return true
        return owner === request && consent.live()
    }

    /** The authenticated card-status grant and original source must both still be live. */
    @Synchronized
    fun automatic(request: TravelApproval): Boolean {
        if (owner !== request || !request.active || !permitted(request)) return false
        return when (val route = pairedSource?.route) {
            is RappCardRoute.Nfc -> {
                request.identity != null || available(request)
            }

            is RappCardRoute.Usb -> {
                (route.ready || request.identity == null) && request.images?.continuousAccess == true
            }

            null -> {
                false
            }
        }
    }

    /** The open page owns its original buffers. Only a fresh projection leaves it. */
    @Synchronized
    fun selectDocument(
        request: TravelApproval,
        route: RappCardRoute,
        document: TravelResult,
    ): TravelResult? {
        if (owner !== request || request.approved || !request.active || request.fromOpenDocument) return null
        val source = pairedSource ?: return null
        if (source.route != route) return null
        val identity = request.identity
        val projection =
            if (identity == null) {
                if (route !is RappCardRoute.Nfc) return null
                document.selectPassport(request.fields)
            } else {
                if (!automatic(request)) return null
                document.selectCard(identity, request.fields)
            } ?: return null
        insertion = source
        entry?.close()
        entry = null
        selected = projection
        request.bindToRegistration(openDocument = true)
        return projection
    }

    /** Borrow from a still-open local passport. Only the authorized checkout takes a copy. */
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
        request.bindToRegistration()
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

    /** Compare only the three fields the holder agreed to share from verified DG1. */
    @Synchronized
    fun accepts(
        request: TravelApproval,
        read: TravelResult,
    ): Boolean {
        if (owner !== request || !request.approved) return false
        if (request.fromOpenDocument) return selected === read && permitted(request)
        if (request.images?.accepts(read) == false) return false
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
        read: TravelResult? = null,
        total: Int? = null,
    ) {
        if (owner !== request) return
        if (!delivered || request.fromOpenDocument) return clear()
        if (request.images != null) {
            images = request.images?.delivered(read, total) ?: return clear()
            owner = null
            return
        }
        if (insertion == null || pending == null || document == null || borrowed != null) return clear()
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
        clearImages()
        owner = null
        insertion = null
        pairedSource = null
        selected = null
        document = null
        borrowed = null
        pending?.close()
        pending = null
        entry?.close()
        entry = null
    }

    private fun clearImages() {
        images?.close()
        images = null
    }
}
