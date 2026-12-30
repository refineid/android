// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import fi.refineid.android.R
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.attemptsLeft
import fi.refineid.android.core.pukAttempts

internal enum class ManagementTask {
    CHANGE_PIN1,
    CHANGE_PIN2,
    RESET_PIN1,
    RESET_PIN2,
    ACTIVATE_CARD,
}

/** FINEID S4-1 sections 4.6.1 and 4.6.2. The activation code spends
 * either a PUK attempt or one attempt on each PIN being changed.
 * Core checks the live counters before presenting the activation code.
 */
internal fun CredentialHealth.activationOnLastAttempt(): Boolean =
    when (activationScheme) {
        CardManagementScheme.PUK -> {
            pukAttempts()?.lastAttempt == true
        }

        CardManagementScheme.PRESET_PIN -> {
            (activationNeeds.pin1 && pin1State.attemptsLeft(scheme)?.lastAttempt == true) ||
                (activationNeeds.pin2 && pin2State.attemptsLeft(scheme)?.lastAttempt == true)
        }

        CardManagementScheme.UNKNOWN -> {
            false
        }
    }

internal fun executableActivationScheme(health: CredentialHealth?): CardManagementScheme? =
    health?.activationScheme?.takeUnless { it == CardManagementScheme.UNKNOWN || health.activationOnLastAttempt() }

/**
 * The notice a PIN change the card answered but did not take shows: a blocked
 * PIN names the PUK reset, anything else is an error whose count the next
 * reading of the card puts in the banner.
 */
internal fun changeRefusalNotice(
    outcome: ManageOutcome,
    task: ManagementTask,
): Int =
    when {
        outcome !is ManageOutcome.Locked -> R.string.error
        task == ManagementTask.CHANGE_PIN1 -> R.string.pin1_blocked
        else -> R.string.pin2_blocked
    }

/**
 * The task a card's answer selects: activation while it awaits activation,
 * the reset of a locked PIN, Change PIN 2 when an EstEID 2025 initial PIN 2
 * still requires change before signing, otherwise the task already chosen.
 */
internal fun taskAfterAnswer(
    health: CredentialHealth?,
    current: ManagementTask,
): ManagementTask =
    when {
        health == null -> {
            current
        }

        health.activationNeeds.any -> {
            ManagementTask.ACTIVATE_CARD
        }

        health.pin1State.attemptsLeft(health.scheme)?.blocked == true -> {
            ManagementTask.RESET_PIN1
        }

        health.pin2State.attemptsLeft(health.scheme)?.blocked == true -> {
            ManagementTask.RESET_PIN2
        }

        health.pin2RequiresChangeBeforeSigning &&
            (current == ManagementTask.CHANGE_PIN1 || current == ManagementTask.ACTIVATE_CARD) -> {
            ManagementTask.CHANGE_PIN2
        }

        current == ManagementTask.ACTIVATE_CARD -> {
            ManagementTask.CHANGE_PIN1
        }

        else -> {
            current
        }
    }
