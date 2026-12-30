// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.runtime.MutableState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import fi.refineid.android.R
import fi.refineid.android.core.ActivationReport
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.AuthenticationCardService
import fi.refineid.android.core.AuthenticationSignFailure
import fi.refineid.android.core.AuthenticationSignResult
import fi.refineid.android.core.AuthenticationSigningAlgorithm
import fi.refineid.android.core.CanSessionStore
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.CardActivationNeeds
import fi.refineid.android.core.CardManagementFailure
import fi.refineid.android.core.CardManagementResult
import fi.refineid.android.core.CardManagementScheme
import fi.refineid.android.core.CardManagementService
import fi.refineid.android.core.CredentialHealth
import fi.refineid.android.core.FINEID_PIN_TRY_LIMIT
import fi.refineid.android.core.ManageOutcome
import fi.refineid.android.core.NativeAuthenticationCertificate
import fi.refineid.android.core.NativeCertificateReadResult
import fi.refineid.android.core.NativeContactlessCore
import fi.refineid.android.core.NativePin1State
import fi.refineid.android.core.NativePin2PreflightResult
import fi.refineid.android.core.NativePin2State
import fi.refineid.android.core.NativePinReferenceScheme
import fi.refineid.android.core.NativeQualifiedCertificate
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.NfcProfile
import fi.refineid.android.core.PersonCardDetails
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin2Submission
import fi.refineid.android.core.PinRetries
import fi.refineid.android.core.QualifiedCardService
import fi.refineid.android.core.QualifiedSignResult
import fi.refineid.android.core.QualifiedSigningAlgorithm
import fi.refineid.android.nfc.IsoDepTechnology
import fi.refineid.android.nfc.NfcObservation
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.nfc.NfcTapPrompts
import fi.refineid.android.rapp.RappAuthAction
import fi.refineid.android.rapp.RappAuthorizationInbox
import fi.refineid.android.rapp.RappDeviceRole
import fi.refineid.android.settings.TimestampAuthorityConfiguration
import fi.refineid.android.settings.TimestampAuthorityRepository
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
internal class MainScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun readyReaderWithCardHidesCardSectionAndExposesBrowserAndIdentity() {
        show(
            snapshot =
                READY_WITH_CARD.copy(
                    holderName = SYNTHETIC_HOLDER_NAME,
                ),
            browserCardService = INERT_BROWSER_CARD_SERVICE,
        )

        composeRule.onNodeWithTag(UiAutomationIds.READER_CARD).assertDoesNotExist()
        composeRule
            .onNodeWithTag(UiAutomationIds.BROWSER_ACTION)
            .performScrollTo()
            .assertIsDisplayed()
            .assertIsEnabled()
        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performScrollTo()
            .assertIsDisplayed()
    }

    @Test
    fun readyCardServiceExposesTheTerseBrowserAction() {
        show(
            snapshot = READY_WITH_CARD,
            browserCardService = INERT_BROWSER_CARD_SERVICE,
        )

        composeRule
            .onNodeWithTag(UiAutomationIds.BROWSER_ACTION)
            .performScrollTo()
            .assertIsDisplayed()
            .assertIsEnabled()
    }

    @Test
    fun activationRequiredReaderOpensActivationInPlaceOfHome() {
        val management = HeldCardManagementService()
        show(
            snapshot =
                UsbReaderSnapshot(
                    status = ReaderConnectionStatus.ACTIVATION_REQUIRED,
                    cardPresence = CardPresence.PRESENT,
                    holderName = SYNTHETIC_HOLDER_NAME,
                ),
            browserCardService = INERT_BROWSER_CARD_SERVICE,
            cardManagementService = management,
        )

        composeRule.onNodeWithTag("CardManagementScreen").assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.BROWSER_ACTION).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.SIGN_ROW).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_SUBMIT_ACTION).assertDoesNotExist()

        composeRule.runOnIdle { management.answer(ORGANIZATION_CARD_AWAITING_ACTIVATION) }

        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_NEW_PIN1_FIELD).assertExists()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_NEW_PIN2_FIELD).assertExists()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_SUBMIT_ACTION).assertIsNotEnabled()
        composeRule
            .onNodeWithText(
                InstrumentationRegistry
                    .getInstrumentation()
                    .targetContext
                    .getString(R.string.organisation_card_activation),
            ).assertIsDisplayed()

        composeRule
            .onNodeWithTag(UiAutomationIds.BROWSER_ACTION)
            .assertDoesNotExist()

        composeRule
            .onNodeWithTag(UiAutomationIds.SIGN_ROW)
            .assertDoesNotExist()
    }

    @Test
    fun onlyThePhoneNeedsAPreparedCardForPairing() {
        val role = mutableStateOf(RappDeviceRole.CUSTODIAN)
        val primed = mutableStateOf(false)
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    nfcSnapshot = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD, isPrimed = primed.value),
                    rappRole = role.value,
                    onRequestPermission = {},
                )
            }
        }
        composeRule.onNodeWithTag("RappPairingRow").assertDoesNotExist()
        composeRule.runOnIdle { primed.value = true }
        composeRule.onNodeWithTag("RappPairingRow").assertExists()
        composeRule.runOnIdle {
            primed.value = false
            role.value = RappDeviceRole.REQUESTER
        }
        composeRule.onNodeWithTag("RappPairingRow").assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.REQUESTER_PAIRING_ROW).assertExists()
    }

    @Test
    fun leavingNfcActivationLetsTheNextCardChooseItsOwnAccess() {
        CanSessionStore.drop()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val waiting = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
        val unactivated =
            NfcReaderSnapshot(status = NfcReaderStatus.ACTIVATION_REQUIRED, cardKind = NfcCardKind.ORGANIZATION)
        val replacement = unactivated.copy(tagGeneration = unactivated.tagGeneration + 1)
        val tap = mutableStateOf(unactivated)
        val management = HeldCardManagementService()
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    nfcSnapshot = tap.value,
                    onRequestPermission = {},
                    nfcCardManagementService = management,
                    onDismissNfcActivation = {
                        assertEquals(replacement, it)
                        tap.value = waiting
                    },
                )
            }
        }
        composeRule.runOnIdle { management.answer(ORGANIZATION_CARD_AWAITING_ACTIVATION) }
        composeRule.onNodeWithText(context.getString(R.string.organisation_card_activation)).assertIsDisplayed()
        composeRule.onNodeWithText(context.getString(R.string.card_pins)).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertIsDisplayed()
        composeRule.runOnIdle { tap.value = replacement }
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertDoesNotExist()
        composeRule.runOnIdle { management.answer(ORGANIZATION_CARD_AWAITING_ACTIVATION) }
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.BACK_ACTION).performClick()
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertDoesNotExist()
        composeRule.onNodeWithText(context.getString(R.string.read_document)).performScrollTo().assertIsDisplayed()

        val personal = waiting.copy(status = NfcReaderStatus.CARD_RECOGNIZED, cardKind = NfcCardKind.PERSONAL)
        composeRule.runOnIdle { tap.value = personal }
        composeRule.onNodeWithText(context.getString(R.string.read_document)).assertIsDisplayed()
        val passport = NfcObservation(IsoDepTechnology.A, NfcProfile.PASSPORT, paceEntries = 1)
        composeRule.runOnIdle { tap.value = personal.copy(observation = passport) }
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD).assertIsDisplayed()
        composeRule.onNodeWithText(context.getString(R.string.cancel)).performClick()
        composeRule.onNodeWithText(context.getString(R.string.read_passport)).assertIsDisplayed()
        composeRule.runOnIdle {
            tap.value =
                personal.copy(
                    observation = NfcObservation(IsoDepTechnology.A, NfcProfile.IDENTITY_CARD, paceEntries = 1),
                )
        }
        composeRule.onNodeWithText(context.getString(R.string.read_identity_card)).assertIsDisplayed()
        composeRule.runOnIdle { tap.value = waiting }
        composeRule.onNodeWithText(context.getString(R.string.read_document)).assertIsDisplayed()
        composeRule.runOnIdle {
            tap.value =
                personal.copy(cardKind = NfcCardKind.ORGANIZATION, pin1AttemptsLeft = PinRetries(INITIAL_RETRIES))
        }
        composeRule.onNodeWithText(context.getString(R.string.read_organisation_card)).performClick()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_ORGANIZATION_PIN1_FIELD).assertIsDisplayed()
    }

    @Test
    fun activationRemainsReachableBesideAnotherRememberedIdentity() {
        val management = HeldCardManagementService()
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot =
                        UsbReaderSnapshot(
                            status = ReaderConnectionStatus.ACTIVATION_REQUIRED,
                            cardPresence = CardPresence.PRESENT,
                            holderName = SYNTHETIC_HOLDER_NAME,
                        ),
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.WAITING_FOR_CARD,
                            holderName = "Other holder",
                            isPrimed = true,
                        ),
                    onRequestPermission = {},
                    cardManagementService = management,
                )
            }
        }
        composeRule.runOnIdle { management.answer(ORGANIZATION_CARD_AWAITING_ACTIVATION) }
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.BACK_ACTION).performClick()
        composeRule.onNodeWithTag(UiAutomationIds.BROWSER_ACTION).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.SIGN_ROW).assertDoesNotExist()
        composeRule.onNodeWithText("Other holder").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(SYNTHETIC_HOLDER_NAME).performScrollTo().performClick()
        composeRule.runOnIdle { management.answer(ORGANIZATION_CARD_AWAITING_ACTIVATION) }
        composeRule.onNodeWithTag(UiAutomationIds.ACTIVATION_CODE_FIELD).assertIsDisplayed()
    }

    @Test
    fun cardRequiringCanAutomaticallyShowsCanDialog() {
        CanSessionStore.drop()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        show(
            snapshot =
                UsbReaderSnapshot(
                    status = ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED,
                    cardPresence = CardPresence.PRESENT,
                ),
        )

        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CAN_DIALOG)
            .assertIsDisplayed()
        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CAN_FIELD)
            .assertIsDisplayed()
        composeRule.onNodeWithText(context.getString(R.string.travel_meter, 0)).assertDoesNotExist()
        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CONNECT_ACTION)
            .assertIsDisplayed()
            .assertIsNotEnabled()
    }

    @Test
    fun cancelingCanDialogDismissesAndCanBeReopenedFromIdentityRow() {
        CanSessionStore.drop()
        show(
            snapshot =
                UsbReaderSnapshot(
                    status = ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED,
                    cardPresence = CardPresence.PRESENT,
                ),
        )

        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CAN_DIALOG)
            .assertIsDisplayed()
        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CANCEL_ACTION)
            .performClick()
        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CAN_DIALOG)
            .assertDoesNotExist()

        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performClick()
        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CAN_DIALOG)
            .assertIsDisplayed()
    }

    @Test
    fun enteringCanAndUnlockingInvokesConnectHandler() {
        CanSessionStore.drop()
        var connectedCan: String? = null
        show(
            snapshot =
                UsbReaderSnapshot(
                    status = ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED,
                    cardPresence = CardPresence.PRESENT,
                ),
            onReaderConnect = { can ->
                connectedCan = can.copyBytes()?.toString(Charsets.US_ASCII)
            },
        )

        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CAN_FIELD)
            .performTextInput("123456")
        composeRule
            .onNodeWithTag(UiAutomationIds.READER_CONNECT_ACTION)
            .assertIsEnabled()
            .performClick()

        assertEquals("123456", connectedCan)
    }

    @Test
    fun usbCheckingDuringSigningKeepsUsbServiceWithoutCanPrompt() {
        val snapshotState =
            mutableStateOf(
                UsbReaderSnapshot(
                    status = ReaderConnectionStatus.READY,
                    cardPresence = CardPresence.PRESENT,
                ),
            )
        showSigning(snapshotState)

        composeRule
            .onNodeWithTag(UiAutomationIds.SIGN_ROW)
            .performScrollTo()
            .performClick()
        composeRule
            .onNodeWithTag(UiAutomationIds.SIGN_SCREEN)
            .assertIsDisplayed()
        composeRule
            .onNodeWithTag(UiAutomationIds.DOCUMENT_SIGNING_CARD)
            .assertIsDisplayed()
        composeRule
            .onNodeWithTag(UiAutomationIds.DOCUMENT_CAN_FIELD)
            .assertDoesNotExist()

        snapshotState.value =
            snapshotState.value.copy(status = ReaderConnectionStatus.CHECKING)

        composeRule
            .onNodeWithTag(UiAutomationIds.DOCUMENT_SIGNING_CARD)
            .assertIsDisplayed()
        composeRule
            .onNodeWithTag(UiAutomationIds.DOCUMENT_CAN_FIELD)
            .assertDoesNotExist()

        snapshotState.value =
            snapshotState.value.copy(status = ReaderConnectionStatus.READY)

        composeRule
            .onNodeWithTag(UiAutomationIds.DOCUMENT_SIGNING_CARD)
            .assertIsDisplayed()
    }

    @Test
    fun contactlessIdentityRowRemovesIdentityAtOnce() {
        var forgotten = false
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    onRequestPermission = {},
                    hasNfc = true,
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.CARD_READY,
                            holderName = SYNTHETIC_HOLDER_NAME,
                        ),
                    onForgetPrimedCard = { forgotten = true },
                )
            }
        }

        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performScrollTo()
            .assertHasNoClickAction()
        composeRule
            .onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION)
            .assertIsDisplayed()
            .performClick()

        assertEquals(true, forgotten)
    }

    @Test
    fun oneIdentityFollowsTheInsertedCardAndReturnsToNfcWhenTheSlotEmpties() {
        val details =
            PersonCardDetails(
                holderName = SYNTHETIC_HOLDER_NAME,
                fullName = SYNTHETIC_HOLDER_NAME,
                authenticationIdentity = AuthenticationCardIdentity.of("synthetic leaf".encodeToByteArray()),
            )
        val wired = READY_WITH_CARD.copy(holderName = SYNTHETIC_HOLDER_NAME, cardDetails = details)
        val reader = mutableStateOf(wired)
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = reader.value,
                    onRequestPermission = {},
                    hasNfc = true,
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.WAITING_FOR_CARD,
                            holderName = SYNTHETIC_HOLDER_NAME,
                            isPrimed = true,
                            cardDetails = details,
                        ),
                )
            }
        }
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performScrollTo().assertHasNoClickAction()
        composeRule.onNodeWithText(SYNTHETIC_HOLDER_NAME).assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION).assertDoesNotExist()
        reader.value = UsbReaderSnapshot(status = ReaderConnectionStatus.READY, cardPresence = CardPresence.NOT_PRESENT)
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION).assertIsDisplayed()
        reader.value = wired
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performScrollTo().assertHasNoClickAction()
        composeRule.onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION).assertDoesNotExist()
    }

    @Test
    fun wiredIdentityRowShowsTheHolderOnly() {
        show(
            snapshot =
                READY_WITH_CARD.copy(
                    holderName = SYNTHETIC_HOLDER_NAME,
                    cardDetails =
                        PersonCardDetails(
                            holderName = SYNTHETIC_HOLDER_NAME,
                            fullName = SYNTHETIC_HOLDER_NAME,
                        ),
                ),
        )

        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performScrollTo()
            .assertIsDisplayed()
            .assertHasNoClickAction()
        composeRule
            .onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION)
            .assertDoesNotExist()
    }

    @Test
    fun emptyReaderOffersOneRemoteTapAndOneCancellationClearsBothWaits() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val inbox = RappAuthorizationInbox(context)
        var cancelled = false
        val prompts = NfcTapPrompts()
        val waiting = mutableStateOf(false)
        val empty = UsbReaderSnapshot(status = ReaderConnectionStatus.READY, cardPresence = CardPresence.NOT_PRESENT)
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = empty,
                    onRequestPermission = {},
                    hasNfc = true,
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.WAITING_FOR_CARD,
                            isPrimed = true,
                            holderName = SYNTHETIC_HOLDER_NAME,
                            awaitingCard = waiting.value,
                        ),
                    onCancelAwaitingCard = { error("A remote request cancelled a local wait") },
                    rappInbox = inbox,
                )
            }
        }
        val release =
            composeRule.runOnIdle {
                inbox.updateForeground(true)
                val finishTap = checkNotNull(prompts.beginRemote(waiting.value))
                inbox.showTapPrompt("request", "Computer", RappAuthAction.DOCUMENT_SIGN) { cancelled = true }
                finishTap
            }
        val prompt = composeRule.onNodeWithTag("RappCardTapMessage")
        prompt.assertIsDisplayed().assertTextEquals(context.getString(R.string.hold_card_against_back))
        composeRule.onNodeWithText(context.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.runOnIdle { waiting.value = prompts.showLocal(true) }
        prompt.assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG).assertDoesNotExist()
        composeRule.onNodeWithText(context.getString(R.string.cancel)).performClick()
        prompt.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG).assertDoesNotExist()
        composeRule.runOnIdle {
            assertEquals(true, cancelled)
            waiting.value = prompts.showLocal(true)
            release()
        }
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG).assertDoesNotExist()
        composeRule.runOnIdle {
            waiting.value = prompts.showLocal(true)
            assertEquals(null, prompts.beginRemote(waiting.value))
        }
        prompt.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG).assertIsDisplayed()
    }

    @Test
    fun awaitingCardShowsNfcCardTapDialogAndCancelInvokesCallback() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        var cancelInvoked = false
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    onRequestPermission = {},
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.WAITING_FOR_CARD,
                            awaitingCard = true,
                        ),
                    onCancelAwaitingCard = { cancelInvoked = true },
                )
            }
        }

        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG)
            .assertIsDisplayed()

        composeRule.onNodeWithText(context.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_CANCEL_ACTION)
            .assertIsDisplayed()
            .performClick()

        assertEquals(true, cancelInvoked)
    }

    @Test
    fun registryOffersCrossTheNativeBoundaryWithoutChangingCredentialFamily() {
        val citizen = PublicHistory.citizen()
        val passport = PublicHistory.passport()
        val personal = NfcCardKind.PERSONAL
        val org = NfcCardKind.ORGANIZATION
        assertEquals(NfcProfile.CITIZEN_CAN, NativeContactlessCore.entry(citizen, personal, null))
        assertEquals(NfcProfile.PASSPORT, NativeContactlessCore.entry(passport, personal, null))
        assertEquals(NfcProfile.UNKNOWN, NativeContactlessCore.entry(passport, org, PinRetries(FINEID_PIN_TRY_LIMIT)))
        assertEquals(NfcProfile.UNKNOWN, NativeContactlessCore.entry(null, org, null))
        assertEquals(NfcProfile.UNKNOWN, NativeContactlessCore.entry(null, org, PinRetries(1)))
        assertEquals(
            NfcProfile.ORGANIZATION_PIN1,
            NativeContactlessCore.entry(null, org, PinRetries(FINEID_PIN_TRY_LIMIT)),
        )
    }

    @Test
    fun tapOffersOnlyTheObservedCredentialAndCancelLastsUntilRemoval() {
        CanSessionStore.drop()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val waiting = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
        val tap = mutableStateOf(waiting)

        fun recognized(profile: NfcProfile) =
            NfcReaderSnapshot(
                status = NfcReaderStatus.CARD_RECOGNIZED,
                observation = NfcObservation(IsoDepTechnology.A, profile, paceEntries = 1),
                cardKind = NfcCardKind.PERSONAL,
            )
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    nfcSnapshot = tap.value,
                    onRequestPermission = {},
                    onNfcConnect = { _, _ -> error("recognition must not submit") },
                    onObservedOrganization = { _, _ -> error("recognition must not submit a PIN") },
                )
            }
        }
        val can = composeRule.onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD)
        val pin = composeRule.onNodeWithTag(UiAutomationIds.NFC_ORGANIZATION_PIN1_FIELD)
        composeRule.runOnIdle { tap.value = recognized(NfcProfile.CITIZEN_CAN) }
        can.assertIsDisplayed()
        pin.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CONNECT_ACTION).assertIsNotEnabled()
        composeRule.onNodeWithText(context.getString(R.string.cancel)).performClick()
        composeRule.runOnIdle { tap.value = tap.value.copy(travelRevision = tap.value.travelRevision + 1) }
        can.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performScrollTo().performClick()
        can.assertIsDisplayed()
        composeRule.onNodeWithText(context.getString(R.string.cancel)).performClick()
        composeRule.runOnIdle { tap.value = waiting }
        composeRule.runOnIdle { tap.value = recognized(NfcProfile.CITIZEN_CAN) }
        can.assertIsDisplayed()
        composeRule.runOnIdle { tap.value = waiting }
        can.assertDoesNotExist()
        val org =
            recognized(NfcProfile.ORGANIZATION_PIN1).copy(
                cardKind = NfcCardKind.ORGANIZATION,
                pin1AttemptsLeft = PinRetries(FINEID_PIN_TRY_LIMIT),
            )
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performScrollTo().performClick()
        composeRule.runOnIdle { tap.value = recognized(NfcProfile.IDENTITY_CARD) }
        can.assertIsDisplayed()
        composeRule.runOnIdle { tap.value = waiting }
        can.assertDoesNotExist()
        composeRule.runOnIdle { tap.value = org }
        pin.assertIsDisplayed()
        can.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_ORGANIZATION_CONNECT_ACTION).assertIsNotEnabled()
        composeRule.runOnIdle { tap.value = waiting }
        pin.assertDoesNotExist()
    }

    @Test
    fun readCardShowsProgressOnlyAfterSubmittingTheCan() {
        CanSessionStore.drop()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val waiting = mutableStateOf(false)
        composeRule.setContent {
            RefineIdTheme {
                val status = if (waiting.value) NfcReaderStatus.WAITING_FOR_CARD else NfcReaderStatus.CARD_RECOGNIZED
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    onRequestPermission = {},
                    hasNfc = true,
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = status,
                            cardKind = NfcCardKind.PERSONAL,
                            awaitingCard = waiting.value,
                        ),
                    onNfcConnect = { can, _ ->
                        checkNotNull(can).close()
                        waiting.value = true
                    },
                )
            }
        }

        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performScrollTo()
            .performClick()

        val field = composeRule.onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD)
        val zero = composeRule.onNodeWithText(context.getString(R.string.travel_meter, 0))
        field.assertIsDisplayed()
        zero.assertDoesNotExist()
        repeat(CanSubmission.CAN_DIGITS) { field.performTextInput(('0'..'9').random().toString()) }
        zero.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CONNECT_ACTION).performClick()
        field.assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.NFC_CARD_TAP_DIALOG).assertIsDisplayed()
        zero.assertIsDisplayed()
    }

    @Test
    fun readCardWithRememberedCanDirectlyConnectsWithoutCanDialog() {
        CanSessionStore.drop()
        CanSessionStore.remember("123456")
        var connectedCan: String? = null
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    onRequestPermission = {},
                    hasNfc = true,
                    onNfcConnect = { can, _ ->
                        connectedCan = can?.copyBytes()?.toString(Charsets.US_ASCII)
                    },
                )
            }
        }

        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performScrollTo()
            .performClick()

        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD)
            .assertDoesNotExist()
        assertEquals("123456", connectedCan)
        CanSessionStore.drop()
    }

    @Test
    fun readCardAfterWrongCanAsksForCanWithEmptyField() {
        CanSessionStore.remember("123456")
        CanSessionStore.drop()
        var connectedCan: String? = null
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    onRequestPermission = {},
                    hasNfc = true,
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.WRONG_CAN,
                            cardKind = NfcCardKind.PERSONAL,
                        ),
                    onNfcConnect = { can, _ ->
                        connectedCan = can?.copyBytes()?.toString(Charsets.US_ASCII)
                    },
                )
            }
        }

        composeRule
            .onNodeWithTag(UiAutomationIds.IDENTITY_ROW)
            .performScrollTo()
            .performClick()

        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD)
            .assertIsDisplayed()

        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CONNECT_ACTION)
            .assertIsNotEnabled()

        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CAN_FIELD)
            .performTextReplacement("654321")

        composeRule
            .onNodeWithTag(UiAutomationIds.NFC_CONNECT_ACTION)
            .assertIsEnabled()
            .performClick()

        assertEquals("654321", connectedCan)
        CanSessionStore.drop()
    }

    private fun show(
        snapshot: UsbReaderSnapshot,
        onRequestPermission: () -> Unit = {},
        onReaderConnect: (CanSubmission) -> Unit = {},
        browserCardService: AuthenticationCardService? = null,
        cardManagementService: CardManagementService? = null,
    ) {
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = snapshot,
                    onRequestPermission = onRequestPermission,
                    onReaderConnect = onReaderConnect,
                    browserCardService = browserCardService,
                    cardManagementService = cardManagementService,
                )
            }
        }
    }

    private fun showSigning(snapshotState: MutableState<UsbReaderSnapshot>) {
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = snapshotState.value,
                    onRequestPermission = {},
                    qualifiedCardService = STRICT_SERVICE,
                    nfcQualifiedCardService = STRICT_SERVICE,
                    timestampAuthorityRepository = BENIGN_REPOSITORY,
                    nfcSnapshot =
                        NfcReaderSnapshot(
                            status = NfcReaderStatus.WAITING_FOR_CARD,
                        ),
                )
            }
        }
    }

    /** Holds each credential probe until the test answers it. */
    private class HeldCardManagementService : CardManagementService {
        private var pending: ((CardManagementResult<CredentialHealth>) -> Unit)? = null

        fun answer(health: CredentialHealth) {
            pending?.invoke(CardManagementResult.Success(health))
            pending = null
        }

        override fun probeCredentialHealth(onResult: (CardManagementResult<CredentialHealth>) -> Unit) {
            pending = onResult
        }

        override fun changePin1(
            currentPin: ByteArray,
            newPin: ByteArray,
            onResult: (CardManagementResult<ManageOutcome>) -> Unit,
        ) = onResult(CardManagementResult.Failure(CardManagementFailure.CARD_UNAVAILABLE))

        override fun changePin2(
            currentPin: ByteArray,
            newPin: ByteArray,
            onResult: (CardManagementResult<ManageOutcome>) -> Unit,
        ) = onResult(CardManagementResult.Failure(CardManagementFailure.CARD_UNAVAILABLE))

        override fun unblockPin1(
            puk: ByteArray,
            newPin: ByteArray,
            onResult: (CardManagementResult<ManageOutcome>) -> Unit,
        ) = onResult(CardManagementResult.Failure(CardManagementFailure.CARD_UNAVAILABLE))

        override fun unblockPin2(
            puk: ByteArray,
            newPin: ByteArray,
            onResult: (CardManagementResult<ManageOutcome>) -> Unit,
        ) = onResult(CardManagementResult.Failure(CardManagementFailure.CARD_UNAVAILABLE))

        override fun activateCard(
            scheme: CardManagementScheme,
            code: ByteArray,
            newPin1: ByteArray?,
            newPin2: ByteArray?,
            onResult: (CardManagementResult<ActivationReport>) -> Unit,
        ) = onResult(CardManagementResult.Failure(CardManagementFailure.CARD_UNAVAILABLE))
    }

    private companion object {
        val ORGANIZATION_CARD_AWAITING_ACTIVATION =
            CredentialHealth(
                pin1State = NativePin1State.Locked,
                pin2State = NativePin2State.Locked,
                pukState = NativePin1State.Remaining(PinRetries(FINEID_PIN_TRY_LIMIT)),
                scheme = NativePinReferenceScheme.ORGANIZATIONAL,
                activationScheme = CardManagementScheme.PUK,
                activationNeeds = CardActivationNeeds(pin1 = true, pin2 = true),
            )

        const val SYNTHETIC_HOLDER_NAME = "MEIKALAINEN MATTI SAKARI"
        const val EXPECTED_PERMISSION_REQUEST_COUNT = 1

        val READY_WITH_CARD =
            UsbReaderSnapshot(
                status = ReaderConnectionStatus.READY,
                cardPresence = CardPresence.PRESENT,
            )

        val STRICT_SERVICE =
            object : QualifiedCardService {
                override fun requestQualifiedCertificate(
                    onResult: (NativeCertificateReadResult<NativeQualifiedCertificate>) -> Unit,
                ): Unit = error("card service must not be touched")

                override fun requestPin2Preflight(onResult: (NativePin2PreflightResult) -> Unit): Unit =
                    error("card service must not be touched")

                override fun requestQualifiedSignature(
                    algorithm: QualifiedSigningAlgorithm,
                    pin2: Pin2Submission,
                    content: ByteArray,
                    expectedCertificate: NativeQualifiedCertificate,
                    onResult: (QualifiedSignResult) -> Unit,
                ): Unit = error("card service must not be touched")

                override fun requestQualifiedDigestSignature(
                    algorithm: QualifiedSigningAlgorithm,
                    pin2: Pin2Submission,
                    digest: ByteArray,
                    expectedCertificate: NativeQualifiedCertificate,
                    stillAllowed: () -> Boolean,
                    onResult: (QualifiedSignResult) -> Unit,
                ): Unit = error("card service must not be touched")
            }

        val BENIGN_REPOSITORY =
            object : TimestampAuthorityRepository {
                override fun load(): List<TimestampAuthorityConfiguration> = emptyList()

                override fun save(authorities: List<TimestampAuthorityConfiguration>) = Unit

                override fun restoreDefaults() = Unit
            }

        val INERT_BROWSER_CARD_SERVICE =
            object : AuthenticationCardService {
                override fun requestAuthenticationCertificate(onResult: (NativeAuthenticationCertificate?) -> Unit) {
                    onResult(null)
                }

                override fun signAuthenticationMessage(
                    algorithm: AuthenticationSigningAlgorithm,
                    pin1: Pin1Submission,
                    message: ByteArray,
                ): AuthenticationSignResult {
                    pin1.close()
                    return AuthenticationSignResult.Failure(
                        AuthenticationSignFailure.CARD_UNAVAILABLE,
                    )
                }

                override fun signAuthenticationDigest(
                    algorithm: AuthenticationSigningAlgorithm,
                    pin1: Pin1Submission,
                    digest: ByteArray,
                ): AuthenticationSignResult {
                    pin1.close()
                    return AuthenticationSignResult.Failure(
                        AuthenticationSignFailure.CARD_UNAVAILABLE,
                    )
                }
            }
    }
}

private const val INITIAL_RETRIES = 3

/** Public historical bytes, without transport framing. Independent registry fixtures. */
private object PublicHistory {
    // ISO/IEC 7816-4 historical bytes, category followed by compact TLVs.
    private const val COMPACT_TLV: Byte = 0x80.toByte()
    private const val CARD_SERVICE_DATA: Byte = 0x31
    private const val PRE_ISSUING_DATA: Byte = 0x65
    private const val STATUS_INDICATOR: Byte = 0x82.toByte()
    private const val SUCCESS: Short = 0x9000.toShort()

    // Field observations recorded in Core atr/src/fineid/tables.rs, Thales MultiApp v5.
    private const val SERVICE_WITH_DIRECTORY: Byte = 0xB8.toByte()
    private const val SERVICE_WITHOUT_DIRECTORY: Byte = 0xD8.toByte()
    private const val MULTIAPP_V5_PREFIX: Short = 0xB085.toShort()
    private const val MAJOR_VERSION: Byte = 0x05
    private const val CITIZEN_REVISION: Short = 0x1024
    private const val PASSPORT_REVISION: Short = 0x0011

    // Citizen history includes an extra tag 1, length 2 (ISO/IEC 7816-4).
    private const val COUNTRY_INDICATOR: Byte = 0x12
    private const val FINLAND: Short = 0x2460

    // ISO/IEC 7816-3, T0 low nibble K counts historical bytes.
    private const val MAX_HISTORY_BYTES = 15

    fun citizen(): ByteArray = history(SERVICE_WITH_DIRECTORY, CITIZEN_REVISION, FINLAND)

    fun passport(): ByteArray = history(SERVICE_WITHOUT_DIRECTORY, PASSPORT_REVISION, null)

    private fun history(
        services: Byte,
        revision: Short,
        issuer: Short?,
    ): ByteArray {
        val buffer = java.nio.ByteBuffer.allocate(MAX_HISTORY_BYTES)
        buffer.put(COMPACT_TLV).put(CARD_SERVICE_DATA).put(services)
        buffer
            .put(PRE_ISSUING_DATA)
            .putShort(MULTIAPP_V5_PREFIX)
            .put(MAJOR_VERSION)
            .putShort(revision)
        if (issuer != null) buffer.put(COUNTRY_INDICATOR).putShort(issuer)
        buffer.put(STATUS_INDICATOR).putShort(SUCCESS)
        return buffer.array().copyOf(buffer.position())
    }
}
