// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class NativePin1StateTest {
    @Test
    fun aVerifiedPinAllowsItsTryLimit() {
        assertEquals(
            PinRetries(FINEID_PIN_TRY_LIMIT),
            NativePin1State.Verified.attemptsLeft(NativePinReferenceScheme.CITIZEN),
        )
    }

    @Test
    fun aCountedPinAllowsWhatTheCardSays() {
        assertEquals(
            PinRetries(ONE_ATTEMPT_SPENT),
            NativePin1State.Remaining(PinRetries(ONE_ATTEMPT_SPENT)).attemptsLeft(NativePinReferenceScheme.CITIZEN),
        )
        assertEquals(PinRetries(BLOCKED), NativePin1State.Locked.attemptsLeft(NativePinReferenceScheme.CITIZEN))
    }

    @Test
    fun aCardThatDoesNotSayGivesNoCount() {
        assertNull(NativePin1State.NoInformation.attemptsLeft(NativePinReferenceScheme.CITIZEN))
        assertNull(NativePin1State.Unrecognized.attemptsLeft(NativePinReferenceScheme.CITIZEN))
    }

    @Test
    fun aCardStillHoldingItsLastVerifyGivesLeaveToHoldThePin() {
        assertNotNull(Pin1Retention.of(CARD, NativePin1State.Verified.attemptsLeft(NativePinReferenceScheme.CITIZEN)))
        assertNull(
            Pin1Retention.of(
                CARD,
                NativePin1State.Remaining(PinRetries(ONE_ATTEMPT_SPENT)).attemptsLeft(NativePinReferenceScheme.CITIZEN),
            ),
        )
        assertNull(Pin1Retention.of(CARD, NativePin1State.NoInformation.attemptsLeft(NativePinReferenceScheme.CITIZEN)))
    }

    private companion object {
        const val ONE_ATTEMPT_SPENT = FINEID_PIN_TRY_LIMIT - 1
        const val BLOCKED = 0
        val CARD =
            checkNotNull(AuthenticationCardIdentity.of("synthetic authentication certificate".encodeToByteArray()))
    }
}
