// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import fi.refineid.android.R
import fi.refineid.android.nfc.NfcIdentityProgress
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
internal class NfcProgressScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun onlyARequestedTapStartsAtZeroAndItsCounterFollowsTheActiveSlot() {
        val nfc = NfcIdentityProgress()
        val usb = NfcIdentityProgress()
        val identity = NfcIdentityProgress()
        val prompted = mutableStateOf(false)
        val preferUsb = mutableStateOf(false)
        val travel = mutableStateOf(false)
        composeRule.setContent {
            RefineIdTheme {
                NfcProgressHost(nfc, identity, usb, preferUsb.value, travel.value) {
                    if (prompted.value) NfcPromptProgress(waitingForTap = true)
                    NfcScreenCounter(showInitial = false)
                }
            }
        }
        counter(0).assertDoesNotExist()
        composeRule.runOnIdle { prompted.value = true }
        counter(0).assertIsDisplayed()
        composeRule.runOnIdle {
            checkNotNull(nfc.begin { true }).accept(1, 2)
            checkNotNull(usb.begin { true }).accept(1, 4)
        }
        counter(HALF).assertIsDisplayed()
        counter(QUARTER).assertDoesNotExist()
        composeRule.runOnIdle { preferUsb.value = true }
        counter(QUARTER).assertIsDisplayed()
        counter(HALF).assertDoesNotExist()
        composeRule.runOnIdle { prompted.value = false }
        counter(QUARTER).assertIsDisplayed()
        composeRule.runOnIdle { travel.value = true }
        counter(QUARTER).assertDoesNotExist()
    }

    @Test
    fun newPromptStartsAtZeroWhileAPreviousCompletionIsStillComposed() {
        val nfc = NfcIdentityProgress()
        val identity = NfcIdentityProgress()
        val usb = NfcIdentityProgress()
        checkNotNull(nfc.begin { true }).finish(success = true)
        composeRule.mainClock.autoAdvance = false
        composeRule.setContent {
            RefineIdTheme {
                NfcProgressHost(nfc, identity, usb, preferUsb = false, showingDocument = false) {
                    NfcPromptProgress(waitingForTap = true)
                }
            }
        }
        counter(0).assertIsDisplayed()
        composeRule.mainClock.autoAdvance = true
        composeRule.runOnIdle { checkNotNull(nfc.begin { true }).accept(1, 2) }
        counter(HALF).assertIsDisplayed()
    }

    private fun counter(percent: Int): androidx.compose.ui.test.SemanticsNodeInteraction {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        return composeRule.onNodeWithText(context.getString(R.string.travel_meter, percent))
    }

    private companion object {
        const val HALF = 50
        const val QUARTER = 25
    }
}
