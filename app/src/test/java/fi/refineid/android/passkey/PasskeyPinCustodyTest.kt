// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.passkey

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.PIN1_MINIMUM_LENGTH
import fi.refineid.android.core.Pin1Counter
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.PinRetries
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyPinCustodyTest {
    private val cache = AuthenticationPinCache()
    private val custody = PasskeyPinCustody(cache)
    private val card = checkNotNull(AuthenticationCardIdentity.of("synthetic".encodeToByteArray()))
    private val retention =
        checkNotNull(
            Pin1Retention.of(card, Pin1Counter(NativePinReferenceScheme.CITIZEN, PinRetries(FINEID_PIN_TRY_LIMIT))),
        )

    private fun candidate() = ByteArray(PIN1_MINIMUM_LENGTH) { '0'.code.toByte() }

    @Test
    fun aCompletionAfterTheSameCardReturnedCannotRepopulateTheCache() {
        val approval = PasskeyPinCustody.Approval(retention, cache.generation) { true }
        cache.clear()
        val late = candidate()
        custody.keep(approval, late)
        assertFalse(cache.hasPin)
        assertTrue(late.all { it == 0.toByte() })
        cache.recordVerified(candidate(), retention)
        assertNull(custody.held(approval))
        cache.clear()
    }

    @Test
    fun aDisconnectedCardCannotReuseOrRetainAPinBeforeTheNextIdleCheck() {
        var connected = true
        val approval = PasskeyPinCustody.Approval(retention, cache.generation) { connected }
        custody.keep(approval, candidate())
        checkNotNull(custody.held(approval)).close()
        connected = false
        assertNull(custody.held(approval))
        val late = candidate()
        custody.keep(approval, late)
        assertTrue(late.all { it == 0.toByte() })
        cache.clear()
    }
}
