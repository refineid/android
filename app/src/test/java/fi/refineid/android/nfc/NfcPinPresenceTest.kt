// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.nfc

import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationPinCache
import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.PIN1_MINIMUM_LENGTH
import fi.refineid.android.core.Pin1Counter
import fi.refineid.android.core.Pin1Retention
import fi.refineid.android.core.PinRetries
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NfcPinPresenceTest {
    private val cache = AuthenticationPinCache()
    private val card = checkNotNull(AuthenticationCardIdentity.of("synthetic".encodeToByteArray()))
    private val retention =
        checkNotNull(
            Pin1Retention.of(card, Pin1Counter(NativePinReferenceScheme.CITIZEN, PinRetries(FINEID_PIN_TRY_LIMIT))),
        )
    private val callbacks = ArrayDeque<Runnable>()
    private val tag = Any()
    private var connected = true
    private var probe: (Any) -> Boolean = { connected }
    private val presence = NfcPinPresence<Any>({ probe(it) }, callbacks::addLast, cache::clear)

    private fun candidate() = ByteArray(PIN1_MINIMUM_LENGTH) { '0'.code.toByte() }

    private fun authenticate(handle: Any = tag): ByteArray {
        presence.discovered(handle)
        assertTrue(presence.begin(handle, keepsField = true))
        return candidate().also { assertTrue(cache.recordVerified(it, retention)) }
    }

    @Test
    fun connectedCardKeepsOneWatchAndIdleLossRevokesEveryCopyAndLateCompletion() {
        val owned = authenticate()
        val generation = cache.generation
        checkNotNull(cache.take(card)).use { taken ->
            taken.copy().use { queued ->
                assertTrue(presence.begin(tag, keepsField = true))
                callbacks.removeFirst().run()
                assertEquals(1, callbacks.size)
                assertTrue(cache.holds(card))
                assertTrue(queued.isLive())
                connected = false
                callbacks.removeFirst().run()
                assertFalse(taken.isLive())
                assertFalse(queued.isLive())
            }
        }
        assertTrue(callbacks.isEmpty())
        assertFalse(cache.hasPin)
        assertTrue(owned.all { it == 0.toByte() })
        val late = candidate()
        assertFalse(cache.recordVerified(late, retention, generation))
        assertTrue(late.all { it == 0.toByte() })
    }

    @Test
    fun retapClearsImmediatelyAndAnOldPollCannotRevokeTheNewTap() {
        authenticate()
        val replacement = Any()
        presence.discovered(replacement)
        assertFalse(cache.hasPin)
        assertFalse(presence.begin(tag, keepsField = true))
        assertTrue(presence.begin(replacement, keepsField = true))
        cache.recordVerified(candidate(), retention)
        connected = false
        callbacks.removeFirst().run()
        assertTrue(cache.hasPin)
        assertFalse(presence.live())
        assertFalse(cache.hasPin)
    }

    @Test
    fun noWatchMeansNoEffectOnUsbAndSwitchingToUsbRetiresNfcOnlyOnce() {
        authenticate()
        presence.usbPresent(true)
        assertFalse(cache.hasPin)
        val generation = cache.generation
        cache.recordVerified(candidate(), retention)
        presence.discovered(tag)
        assertFalse(presence.begin(tag, keepsField = true))
        presence.release()
        presence.discovered(null)
        callbacks.removeFirst().run()
        assertEquals(generation, cache.generation)
        assertTrue(cache.hasPin)
        cache.clear()
    }

    @Test
    fun aFreshOneShotCommandDoesNotArmReuseOrInvalidateItsOwnGeneration() {
        val generation = cache.generation
        presence.discovered(tag)
        assertTrue(presence.begin(tag, keepsField = false))
        assertFalse(presence.live())
        assertTrue(callbacks.isEmpty())
        assertEquals(generation, cache.generation)
    }

    @Test
    fun aNewWatchNeverAuthorizesAnEarlierOneShotOrAReleasedHandle() {
        presence.discovered(tag)
        val discovery = presence.captureDiscovery()
        assertTrue(presence.begin(tag, keepsField = false))
        val oneShot = presence.captureWatch()
        assertTrue(presence.begin(tag, keepsField = true))
        val firstWatch = presence.captureWatch()
        assertTrue(firstWatch())
        assertFalse(oneShot())
        presence.release()
        assertTrue(presence.begin(tag, keepsField = true))
        assertTrue(discovery())
        assertFalse(firstWatch())
        presence.discovered(tag)
        assertTrue(presence.begin(tag, keepsField = true))
        assertTrue(presence.live())
        assertFalse(discovery())
        assertFalse(firstWatch())
        assertFalse(oneShot())
    }

    @Test
    fun invalidatedHandleOrTagServiceLosesCustodyEvenBeforeTheScheduledCheck() {
        authenticate()
        probe = { throw SecurityException() }
        assertFalse(presence.live())
        assertFalse(cache.hasPin)
        authenticate()
        probe = { throw IllegalStateException() }
        assertFalse(presence.live())
        assertFalse(cache.hasPin)
    }
}
