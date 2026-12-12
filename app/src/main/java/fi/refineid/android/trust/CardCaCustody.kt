// Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

package fi.refineid.android.trust

import fi.refineid.android.core.CardCaReadAnswer

/**
 * What a card session asks around an on-card CA read. On-card CA
 * certificates are never persisted to disk; trust anchors originate
 * solely from the verified EU Trusted Lists.
 */
internal interface CardCaCustody {
    /** [leafCertificate] is borrowed. */
    fun holdsChainFor(leafCertificate: ByteArray): Boolean

    /** Observes the card's answers when on-card CA files were read. */
    fun admitCardRead(answers: List<CardCaReadAnswer>)

    companion object {
        /** No disk cache: the card is not asked for persistent CA storage. */
        val NONE: CardCaCustody =
            object : CardCaCustody {
                override fun holdsChainFor(leafCertificate: ByteArray): Boolean = true

                override fun admitCardRead(answers: List<CardCaReadAnswer>) = Unit
            }
    }
}
