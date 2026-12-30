// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.R
import fi.refineid.android.core.CardActivationNeeds
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.PinRetries
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class PinChangeTaskTest {
    @Test
    fun anOrganisationCardKeepsTheSignaturePin2ChangeChosen() {
        assertEquals(
            ManagementTask.CHANGE_PIN2,
            taskAfterAnswer(organisationCard(), ManagementTask.CHANGE_PIN2),
        )
    }

    @Test
    fun aWrongCurrentSignaturePin2KeepsTheChangeWithTheCardsCount() {
        val counted = organisationCard(NativePin2State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT - 1)))
        assertEquals(ManagementTask.CHANGE_PIN2, taskAfterAnswer(counted, ManagementTask.CHANGE_PIN2))
        assertEquals(
            R.string.error,
            changeRefusalNotice(
                ManageOutcome.WrongCredential(PinRetries(FINEID_PIN_TRY_LIMIT - 1)),
                ManagementTask.CHANGE_PIN2,
            ),
        )
    }

    @Test
    fun aBlockedSignaturePin2OffersThePukReset() {
        assertEquals(
            R.string.pin2_blocked,
            changeRefusalNotice(ManageOutcome.Locked, ManagementTask.CHANGE_PIN2),
        )
        assertEquals(
            ManagementTask.RESET_PIN2,
            taskAfterAnswer(organisationCard(NativePin2State.Locked), ManagementTask.CHANGE_PIN2),
        )
    }

    @Test
    fun aBlockedBasicPin1NamesItsOwnReset() {
        assertEquals(
            R.string.pin1_blocked,
            changeRefusalNotice(ManageOutcome.Locked, ManagementTask.CHANGE_PIN1),
        )
    }

    @Test
    fun activationReservesTheLastTryOfTheCredentialItPresents() {
        val both = CardActivationNeeds(pin1 = true, pin2 = true)
        val lastPin1 = NativePin1State.Remaining(PinRetries(1))
        val lastPin2 = NativePin2State.Remaining(PinRetries(1))
        val puk = organisationCard().copy(activationNeeds = both)
        val preset = puk.copy(activationScheme = CardManagementScheme.PRESET_PIN)
        assertNull(executableActivationScheme(puk.copy(pukState = lastPin1)))
        assertNull(executableActivationScheme(preset.copy(pin1State = lastPin1)))
        assertNull(executableActivationScheme(preset.copy(pin2State = lastPin2)))
        assertEquals(
            CardManagementScheme.PUK,
            executableActivationScheme(puk.copy(pin1State = lastPin1, pin2State = lastPin2)),
        )
        assertEquals(
            CardManagementScheme.PRESET_PIN,
            executableActivationScheme(
                preset.copy(pin1State = lastPin1, pukState = lastPin1, activationNeeds = both.copy(pin1 = false)),
            ),
        )
    }

    @Test
    fun executableActivationSchemeRejectsUnansweredAndUnknownSchemes() {
        assertNull(executableActivationScheme(null))
        assertNull(executableActivationScheme(organisationCard(activationScheme = CardManagementScheme.UNKNOWN)))
        assertEquals(
            CardManagementScheme.PUK,
            executableActivationScheme(organisationCard(activationScheme = CardManagementScheme.PUK)),
        )
        assertEquals(
            CardManagementScheme.PRESET_PIN,
            executableActivationScheme(organisationCard(activationScheme = CardManagementScheme.PRESET_PIN)),
        )
    }

    @Test
    fun estonianCardWithUnchangedPin2SelectsChangePin2ByDefault() {
        val estonian =
            CredentialHealth(
                pin1State = NativePin1State.Remaining(PinRetries(INITIAL_TRIES)),
                pin2State = NativePin2State.Remaining(PinRetries(INITIAL_TRIES)),
                pukState = NativePin1State.Remaining(PinRetries(INITIAL_TRIES)),
                scheme = NativePinReferenceScheme.ESTONIAN,
                activationScheme = CardManagementScheme.UNKNOWN,
                activationNeeds = CardActivationNeeds(pin1 = false, pin2 = false),
                pin2RequiresChangeBeforeSigning = true,
            )
        assertEquals(
            ManagementTask.CHANGE_PIN2,
            taskAfterAnswer(estonian, ManagementTask.CHANGE_PIN1),
        )
        assertEquals(
            ManagementTask.RESET_PIN2,
            taskAfterAnswer(estonian, ManagementTask.RESET_PIN2),
        )
        assertEquals(
            ManagementTask.RESET_PIN2,
            taskAfterAnswer(estonian.copy(pin2State = NativePin2State.Locked), ManagementTask.CHANGE_PIN1),
        )
        assertEquals(
            ManagementTask.RESET_PIN2,
            taskAfterAnswer(
                estonian.copy(pin2State = NativePin2State.Remaining(PinRetries(0))),
                ManagementTask.CHANGE_PIN1,
            ),
        )
        assertEquals(
            ManagementTask.RESET_PIN1,
            taskAfterAnswer(
                estonian.copy(pin1State = NativePin1State.Remaining(PinRetries(0))),
                ManagementTask.CHANGE_PIN1,
            ),
        )
    }

    private fun organisationCard(
        pin2State: NativePin2State = NativePin2State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)),
        activationScheme: CardManagementScheme = CardManagementScheme.PUK,
    ) = CredentialHealth(
        pin1State = NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)),
        pin2State = pin2State,
        pukState = NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)),
        scheme = NativePinReferenceScheme.ORGANIZATIONAL,
        activationScheme = activationScheme,
        activationNeeds = CardActivationNeeds(pin1 = false, pin2 = false),
    )
}

private const val INITIAL_TRIES = 3
