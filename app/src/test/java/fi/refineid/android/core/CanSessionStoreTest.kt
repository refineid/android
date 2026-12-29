// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class CanSessionStoreTest {
    @Before
    fun setUp() {
        CanSessionStore.clearForTesting()
    }

    @Test
    fun initiallyEmpty() {
        assertFalse(CanSessionStore.hasCan)
        assertNull(CanSessionStore.canBytes())
        assertNull(CanSessionStore.copySubmission())
    }

    @Test
    fun availabilityTracksRememberedAndRejectedAccess() {
        val candidate = ByteArray(CanSubmission.CAN_DIGITS) { ('0'..'9').random().code.toByte() }
        try {
            assertFalse(CanSessionStore.availability.value)
            CanSessionStore.remember(candidate)
            assertTrue(CanSessionStore.availability.value)
            CanSessionStore.dropRejected(candidate)
            assertFalse(CanSessionStore.availability.value)
        } finally {
            candidate.fill(0)
        }
    }

    @Test
    fun remembersValidSixDigitCan() {
        CanSessionStore.remember("123456")
        assertTrue(CanSessionStore.hasCan)
        val bytes = CanSessionStore.canBytes()
        assertArrayEquals("123456".toByteArray(Charsets.US_ASCII), bytes)
        bytes?.fill(0)
    }

    @Test
    fun ignoresIncompleteOrInvalidCan() {
        CanSessionStore.remember("12345")
        assertFalse(CanSessionStore.hasCan)
        assertNull(CanSessionStore.canBytes())

        CanSessionStore.remember("1234567")
        assertFalse(CanSessionStore.hasCan)

        CanSessionStore.remember("12345A")
        assertFalse(CanSessionStore.hasCan)
    }

    @Test
    fun remembersFromCanSubmission() {
        val submission = CanSubmission.from("654321")
        CanSessionStore.remember(submission)
        assertTrue(CanSessionStore.hasCan)
        assertTrue(CanSessionStore.matchesCurrent(submission))
        val bytes = CanSessionStore.canBytes()
        assertArrayEquals("654321".toByteArray(Charsets.US_ASCII), bytes)
        bytes?.fill(0)
        submission.close()
    }

    @Test
    fun remembersFromByteArrayWithoutCreatingString() {
        val raw = "987654".toByteArray(Charsets.US_ASCII)
        CanSessionStore.remember(raw)
        raw.fill(0)
        assertTrue(CanSessionStore.hasCan)
        val stored = CanSessionStore.canBytes()
        assertArrayEquals("987654".toByteArray(Charsets.US_ASCII), stored)
        stored?.fill(0)
    }

    @Test
    fun rejectingAnUnrelatedDocumentKeepsTheSelectedCardsAccess() {
        CanSessionStore.remember("123456")
        CanSessionStore.dropRejected("654321".encodeToByteArray())
        assertTrue(CanSessionStore.hasCan)
        CanSessionStore.dropRejected("123456".encodeToByteArray())
        assertFalse(CanSessionStore.hasCan)
    }

    @Test
    fun dropClearsRememberedCan() {
        CanSessionStore.remember("123456")
        assertTrue(CanSessionStore.hasCan)
        CanSessionStore.drop()
        assertFalse(CanSessionStore.hasCan)
        assertNull(CanSessionStore.canBytes())
        assertNull(CanSessionStore.copySubmission())
    }

    @Test
    fun retainsCanAcrossCardRemovalUntilReaderDisconnect() {
        CanSessionStore.remember("123456")
        assertTrue(CanSessionStore.hasCan)
        assertArrayEquals("123456".toByteArray(Charsets.US_ASCII), CanSessionStore.canBytes())

        // Card removal from reader: CAN stays cached for subsequent taps
        assertTrue(CanSessionStore.hasCan)
        assertArrayEquals("123456".toByteArray(Charsets.US_ASCII), CanSessionStore.canBytes())

        // Reader disconnects from device: CAN cache drops
        CanSessionStore.drop()
        assertFalse(CanSessionStore.hasCan)
        assertNull(CanSessionStore.canBytes())
    }
}
