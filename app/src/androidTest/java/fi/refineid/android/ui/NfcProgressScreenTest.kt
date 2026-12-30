// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import fi.refineid.android.R
import fi.refineid.android.core.CanSessionStore
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.PIN1_MINIMUM_LENGTH
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.nfc.NfcIdentityProgress
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.rapp.RappAuthAction
import fi.refineid.android.rapp.RappAuthorizationInbox
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.After
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
internal class NfcProgressScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Before
    @After
    fun clearTransientAccessNumber() {
        CanSessionStore.clearForTesting()
    }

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
            checkNotNull(usb.begin { true }).accept(1, TOTAL_READ_STEPS)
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
    fun organizationEntryYieldsToProgressLocally() = organizationRead(remote = false)

    @Test
    fun pairedOrganizationEntryYieldsToProgress() = organizationRead(remote = true)

    private fun organizationRead(remote: Boolean) {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val inbox = if (remote) RappAuthorizationInbox(context) else null
        val nfc = NfcIdentityProgress()
        val identity = NfcIdentityProgress()
        val usb = NfcIdentityProgress()
        val status = mutableStateOf(NfcReaderStatus.CARD_RECOGNIZED)
        val cancelled = mutableStateOf(false)
        composeRule.setContent {
            RefineIdTheme {
                NfcProgressHost(nfc, identity, usb, preferUsb = false, showingDocument = false) {
                    MainScreen(
                        snapshot = UsbReaderSnapshot(),
                        onRequestPermission = {},
                        hasNfc = true,
                        nfcSnapshot =
                            NfcReaderSnapshot(
                                status = status.value,
                                cardKind = NfcCardKind.ORGANIZATION,
                                pin1AttemptsLeft = PinRetries(INITIAL_RETRIES),
                                awaitingCard = status.value == NfcReaderStatus.WAITING_FOR_CARD && !cancelled.value,
                            ),
                        rappInbox = inbox,
                        onCancelAwaitingCard = { cancelled.value = true },
                        onNfcConnect = { can, pin ->
                            check(can == null)
                            checkNotNull(pin).close()
                            status.value = NfcReaderStatus.CONNECTING
                        },
                    )
                }
            }
        }
        if (inbox == null) {
            composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performScrollTo().performClick()
        } else {
            composeRule.runOnIdle {
                inbox.updateForeground(true)
                inbox.showTapPrompt("request", "Computer", RappAuthAction.BROWSER_AUTH) {}
            }
        }
        val field = composeRule.onNodeWithTag(UiAutomationIds.NFC_ORGANIZATION_PIN1_FIELD)
        val submit = composeRule.onNodeWithTag(UiAutomationIds.NFC_ORGANIZATION_CONNECT_ACTION)
        submit.assertTextEquals(context.getString(R.string.read))
        field.assertIsDisplayed()
        counter(0).assertDoesNotExist()
        repeat(PIN1_MINIMUM_LENGTH) { field.performTextInput(('0'..'9').random().toString()) }
        counter(0).assertDoesNotExist()
        submit.performClick()
        field.assertDoesNotExist()
        submit.assertDoesNotExist()
        counter(0).assertIsDisplayed()
        composeRule.runOnIdle { checkNotNull(nfc.begin { true }).accept(1, 2) }
        counter(HALF).assertIsDisplayed()
        if (!remote) {
            composeRule.runOnIdle {
                nfc.clear()
                status.value = NfcReaderStatus.WAITING_FOR_CARD
            }
            composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG).assertIsDisplayed()
            field.assertDoesNotExist()
            composeRule.runOnIdle { status.value = NfcReaderStatus.CHECKING }
            counter(0).assertIsDisplayed()
            field.assertDoesNotExist()
            composeRule.runOnIdle { status.value = NfcReaderStatus.CONNECTING }
            counter(0).assertIsDisplayed()
            field.assertDoesNotExist()
        }
        composeRule.runOnIdle { status.value = NfcReaderStatus.CARD_RECOGNIZED }
        field.assertIsDisplayed()
        counter(HALF).assertDoesNotExist()
        counter(0).assertDoesNotExist()
        if (!remote) {
            composeRule.runOnIdle { status.value = NfcReaderStatus.WAITING_FOR_CARD }
            composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_CANCEL_ACTION).performClick()
            field.assertDoesNotExist()
            submit.assertDoesNotExist()
            counter(0).assertDoesNotExist()
        }
    }

    @Test
    fun browserOffersCorrectionAfterOrganizationPinOrCanRefusal() {
        val status = mutableStateOf(NfcReaderStatus.CARD_RECOGNIZED)
        val kind = mutableStateOf(NfcCardKind.ORGANIZATION)
        composeRule.setContent {
            RefineIdTheme {
                BrowserCardUnlockDialog(
                    status = status.value,
                    primed = false,
                    card = NfcCardAnswer(kind.value, null),
                    onUnlock = { can, pin ->
                        pin.close()
                        can?.close()
                        status.value = NfcReaderStatus.CONNECTING
                    },
                    onCancel = {},
                )
            }
        }
        val pin = composeRule.onNodeWithTag(UiAutomationIds.BROWSER_UNLOCK_PIN1_FIELD)
        val can = composeRule.onNodeWithTag(UiAutomationIds.BROWSER_UNLOCK_CAN_FIELD)
        val submit = composeRule.onNodeWithTag(UiAutomationIds.BROWSER_UNLOCK_ACTION)

        fun submitAndCheckProgress() {
            repeat(PIN1_MINIMUM_LENGTH) { pin.performTextInput(('0'..'9').random().toString()) }
            counter(0).assertDoesNotExist()
            submit.performClick()
            pin.assertDoesNotExist()
            can.assertDoesNotExist()
            submit.assertDoesNotExist()
            counter(0).assertIsDisplayed()
        }
        can.assertDoesNotExist()
        submitAndCheckProgress()
        composeRule.runOnIdle { status.value = NfcReaderStatus.CARD_RECOGNIZED }
        pin.assertIsDisplayed()
        counter(0).assertDoesNotExist()
        submitAndCheckProgress()
        composeRule.runOnIdle { status.value = NfcReaderStatus.CARD_NOT_SUPPORTED }
        counter(0).assertDoesNotExist()
        composeRule.runOnIdle { status.value = NfcReaderStatus.CARD_RECOGNIZED }
        composeRule.runOnIdle { kind.value = NfcCardKind.PERSONAL }
        repeat(CanSubmission.CAN_DIGITS) { can.performTextInput(('0'..'9').random().toString()) }
        submitAndCheckProgress()
        composeRule.runOnIdle { status.value = NfcReaderStatus.WRONG_CAN }
        can.assertIsDisplayed()
        pin.assertIsDisplayed()
        counter(0).assertDoesNotExist()
    }

    @Test
    fun checkingReaderHidesSubmittedAccessNumberUntilRetry() {
        val status = mutableStateOf(ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED)
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(status = status.value, cardPresence = CardPresence.PRESENT),
                    onRequestPermission = {},
                    onReaderConnect = { can ->
                        can.close()
                        status.value = ReaderConnectionStatus.CHECKING
                    },
                )
            }
        }
        val field = composeRule.onNodeWithTag(UiAutomationIds.READER_CAN_FIELD)
        val submit = composeRule.onNodeWithTag(UiAutomationIds.READER_CONNECT_ACTION)
        repeat(CanSubmission.CAN_DIGITS) { field.performTextInput(('0'..'9').random().toString()) }
        counter(0).assertDoesNotExist()
        submit.performClick()
        counter(0).assertIsDisplayed()
        field.assertDoesNotExist()
        submit.assertDoesNotExist()
        composeRule.runOnIdle { status.value = ReaderConnectionStatus.WRONG_ACCESS_NUMBER }
        field.assertIsDisplayed()
        counter(0).assertDoesNotExist()
    }

    @Test
    fun remoteCanEntryTracksAvailableAccessAcrossSubmissionCheckingAndRejection() {
        val nfc = NfcIdentityProgress()
        val identity = NfcIdentityProgress()
        val usb = NfcIdentityProgress()
        val inbox = RappAuthorizationInbox(InstrumentationRegistry.getInstrumentation().targetContext)
        val status = mutableStateOf(NfcReaderStatus.WAITING_FOR_CARD)
        var accept = false
        composeRule.setContent {
            RefineIdTheme {
                NfcProgressHost(nfc, identity, usb, preferUsb = false, showingDocument = false) {
                    MainScreen(
                        snapshot = UsbReaderSnapshot(),
                        onRequestPermission = {},
                        nfcSnapshot = NfcReaderSnapshot(status = status.value),
                        rappInbox = inbox,
                        onNfcConnect = { can, _ ->
                            if (accept) CanSessionStore.remember(checkNotNull(can))
                            can?.close()
                        },
                    )
                }
            }
        }
        composeRule.runOnIdle {
            inbox.updateForeground(true)
            inbox.showTapPrompt("request", "Computer", RappAuthAction.BROWSER_AUTH) {}
        }
        val field = composeRule.onNodeWithTag("RappCardTapCan")

        fun submit() {
            repeat(CanSubmission.CAN_DIGITS) { field.performTextInput(('0'..'9').random().toString()) }
            counter(0).assertDoesNotExist()
            composeRule.onNodeWithTag("RappCardTapCanSubmit").performClick()
        }
        field.assertIsDisplayed()
        counter(0).assertDoesNotExist()
        composeRule.runOnIdle { checkNotNull(nfc.begin { true }).accept(1, 2) }
        counter(HALF).assertDoesNotExist()
        composeRule.runOnIdle { nfc.clear() }
        submit()
        field.assertIsDisplayed()
        counter(0).assertDoesNotExist()
        composeRule.runOnIdle { accept = true }
        submit()
        field.assertDoesNotExist()
        counter(0).assertIsDisplayed()
        composeRule.runOnIdle { CanSessionStore.drop() }
        field.assertIsDisplayed()
        counter(0).assertDoesNotExist()
        submit()
        composeRule.runOnIdle { status.value = NfcReaderStatus.CHECKING }
        field.assertDoesNotExist()
        counter(0).assertIsDisplayed()
        composeRule.runOnIdle { checkNotNull(nfc.begin { true }).accept(1, 2) }
        counter(HALF).assertIsDisplayed()
        composeRule.runOnIdle { status.value = NfcReaderStatus.WRONG_CAN }
        field.assertIsDisplayed()
        counter(HALF).assertDoesNotExist()
        counter(0).assertDoesNotExist()
        submit()
        composeRule.runOnIdle { status.value = NfcReaderStatus.WAITING_FOR_CARD }
        field.assertDoesNotExist()
        counter(0).assertIsDisplayed()
        counter(HALF).assertDoesNotExist()
        composeRule.runOnIdle { checkNotNull(nfc.begin { true }).accept(1, 2) }
        counter(HALF).assertIsDisplayed()
    }

    @Test
    fun currentPartialReadSurvivesTheTransitionOutOfCanEntry() {
        val nfc = NfcIdentityProgress()
        val identity = NfcIdentityProgress()
        val usb = NfcIdentityProgress()
        val entering = mutableStateOf(true)
        composeRule.setContent {
            RefineIdTheme {
                NfcProgressHost(nfc, identity, usb, preferUsb = false, showingDocument = false) {
                    NfcPromptProgress(waitingForTap = true, enteringCredentials = entering.value)
                }
            }
        }
        counter(0).assertDoesNotExist()
        composeRule.runOnIdle { checkNotNull(identity.begin { true }).accept(1, 2) }
        counter(HALF).assertDoesNotExist()
        composeRule.runOnIdle { entering.value = false }
        counter(HALF).assertIsDisplayed()
        counter(0).assertDoesNotExist()
    }

    @Test
    fun currentCompletionSurvivesTheTransitionOutOfCanEntry() {
        val nfc = NfcIdentityProgress()
        val identity = NfcIdentityProgress()
        val usb = NfcIdentityProgress()
        val entering = mutableStateOf(true)
        composeRule.setContent {
            RefineIdTheme {
                NfcProgressHost(nfc, identity, usb, preferUsb = false, showingDocument = false) {
                    NfcPromptProgress(waitingForTap = true, enteringCredentials = entering.value)
                }
            }
        }
        counter(0).assertDoesNotExist()
        composeRule.runOnIdle { checkNotNull(identity.begin { true }).finish(success = true) }
        counter(TravelObserver.FULL_PERCENT).assertDoesNotExist()
        composeRule.runOnIdle { entering.value = false }
        counter(TravelObserver.FULL_PERCENT).assertIsDisplayed()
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

private const val TOTAL_READ_STEPS = 4

private const val INITIAL_RETRIES = 3
