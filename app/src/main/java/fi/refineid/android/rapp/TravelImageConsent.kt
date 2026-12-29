// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult

/** New for each authenticated bridge, even when the same paired computer reconnects. */
internal class TravelConnection

/** Section 9.4. The live USB checkout and any images delivered on this connection. */
internal class TravelImageConsent(
    private val connection: TravelConnection,
    private val source: RappCardLifetime.Insertion,
    private val identity: AuthenticationCardIdentity?,
    private val fields: TravelFields,
    previous: Grant?,
) {
    class Grant(
        val connection: TravelConnection,
        val source: RappCardLifetime.Insertion,
        val identity: AuthenticationCardIdentity?,
        val document: TravelResult.Binding,
        val present: () -> Boolean,
    ) : AutoCloseable {
        private val images = mutableMapOf<Int, TravelResult.Binding.Image>()

        /** The access monitor serializes copies, final delivery and erasure. Never cache an absent DG7. */
        fun remember(
            fields: TravelFields,
            read: TravelResult,
            total: Int,
        ) {
            if (fields.mask in images || !document.matches(read)) return
            when (fields.mask) {
                PORTRAIT -> if (read.portrait == null || read.signature != null) return
                SIGNATURE -> if (read.signature == null || read.portrait != null) return
                else -> return
            }
            images[fields.mask] = document.Image(read, total)
        }

        fun copyImage(fields: TravelFields): Pair<TravelResult, Int>? =
            images[fields.mask]?.let { it.copyForDelivery() to it.total }

        override fun close() {
            images.values.forEach { it.close() }
            images.clear()
        }
    }

    private val prior =
        previous?.takeIf {
            val image = fields.mask == PORTRAIT || fields.mask == SIGNATURE
            image && it.connection === connection && it.source === source && it.identity == identity
        }

    @Volatile
    private var present: (() -> Boolean)? = null

    @Volatile
    var continuousAccess = false
        private set

    @Volatile
    private var reusable = false
    private var verified: TravelResult.Binding? = null

    /** Bind every USB request. Only a monitored insertion can also authorize later images. */
    fun observe(
        generation: Int,
        cached: Boolean,
        monitored: Boolean,
        current: () -> Boolean,
    ) {
        val usb = source.route as? RappCardRoute.Usb ?: return
        if (present != null) return
        present = { usb.generation == generation && current() }
        if (!monitored || !live()) return
        continuousAccess = cached
        reusable =
            when (fields.mask) {
                TravelFields.DETAILS -> true
                PORTRAIT, SIGNATURE -> cached && prior?.present?.invoke() == true
                else -> false
            }
    }

    val continuesGrant: Boolean get() = prior != null
    val includesImages: Boolean get() = reusable && fields.mask == TravelFields.DETAILS
    val covered: Boolean get() = reusable && !includesImages

    fun live(): Boolean = present?.invoke() != false && (!covered || prior?.present?.invoke() == true)

    /** Called under the access monitor only after validating the selected files. */
    fun accepts(read: TravelResult): Boolean {
        if (!live()) return false
        if (!reusable) return true
        if (covered && prior?.document?.matches(read) != true) return false
        verified = read.binding()
        return verified != null
    }

    /** Called under the same monitor after the final successful transport acknowledgement. */
    fun delivered(
        read: TravelResult?,
        total: Int?,
    ): Grant? {
        val proof = present ?: return null
        val document = verified ?: return null
        if (!live()) return null
        if (includesImages) return Grant(connection, source, identity, document, proof)
        if (read != null && total != null) prior?.remember(fields, read, total)
        return prior
    }

    private companion object {
        const val PORTRAIT = TravelFields.BINDING or TravelFields.PORTRAIT
        const val SIGNATURE = TravelFields.BINDING or TravelFields.SIGNATURE
    }
}
