// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult

/** New for each authenticated bridge, even when the same paired computer reconnects. */
internal class TravelConnection

/** Section 9.4. No CAN or previous result is a decision to share an image. */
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
    )

    private val prior =
        previous?.takeIf {
            it.connection === connection && it.source === source && it.identity == identity
        }

    @Volatile
    private var present: (() -> Boolean)? = null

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
        reusable =
            when (fields.mask) {
                TravelFields.DETAILS -> true
                PORTRAIT, SIGNATURE -> cached && prior?.present?.invoke() == true
                else -> false
            }
    }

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
    fun delivered(): Grant? {
        val proof = present ?: return null
        val document = verified ?: return null
        if (!live()) return null
        return Grant(connection, source, identity, document, proof)
    }

    private companion object {
        const val PORTRAIT = TravelFields.BINDING or TravelFields.PORTRAIT
        const val SIGNATURE = TravelFields.BINDING or TravelFields.SIGNATURE
    }
}
