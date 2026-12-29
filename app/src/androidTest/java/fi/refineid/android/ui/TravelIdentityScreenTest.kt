// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.content.res.Configuration
import android.graphics.Bitmap
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import fi.refineid.android.R
import fi.refineid.android.RefineIdApplication
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.nfc.NfcReaderStatus
import fi.refineid.android.rapp.RappCardLifetime
import fi.refineid.android.rapp.RappCardRoute
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.rapp.TravelConnection
import fi.refineid.android.rapp.TravelImageConsent
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.Locale

@RunWith(AndroidJUnit4::class)
internal class TravelIdentityScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val app: RefineIdApplication = ApplicationProvider.getApplicationContext()

    @Test
    fun initialReadReplacesTheIdentityRowAndClearsOnFieldLoss() {
        val travel = TravelController(app.readerController, app.nfcReaderController)
        val meter = travel.identityProgress
        val read = checkNotNull(meter.begin { true })
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = UsbReaderSnapshot(),
                    travel = travel,
                    onRequestPermission = {},
                    hasNfc = true,
                )
            }
        }

        fun expectMeter(percent: Int) {
            composeRule
                .onNodeWithText(
                    app.getString(R.string.travel_meter, percent),
                ).performScrollTo()
                .assertIsDisplayed()
            composeRule.onNodeWithText(app.getString(R.string.read_identity_card)).assertDoesNotExist()
        }
        expectMeter(0)
        composeRule.runOnIdle { read.accept(1, 4) }
        expectMeter(25)
        composeRule.runOnIdle { read.accept(4, 4) }
        expectMeter(99)
        composeRule.runOnIdle {
            meter.clear()
            read.finish(true)
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 100)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.read_identity_card)).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun travelShowsZeroWhileWaitingForTheFirstReply() {
        val view = TravelView(null, null, false, true, false, null, 0L)
        composeRule.setContent {
            RefineIdTheme {
                Column { TravelReading(view) }
            }
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_place)).assertIsDisplayed()
        composeRule.runOnIdle { view.detected = true }
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.runOnIdle { view.percent = 50 }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 50)).assertIsDisplayed()
    }

    @Test
    fun usbTravelShowsProgressWithoutNfcInstructions() {
        val view = TravelView(null, null, true, true, false, null, null)
        composeRule.setContent {
            RefineIdTheme {
                Column { TravelReading(view) }
            }
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_place)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertDoesNotExist()
        composeRule.runOnIdle {
            view.detected = true
            view.percent = 50
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 50)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertDoesNotExist()
    }

    private fun requestView(
        needsEntry: Boolean,
        shown: () -> Unit = {},
    ): TravelView {
        val request =
            TravelApproval(
                "operation",
                "Computer",
                null,
                TravelFields(TravelFields.SURNAME),
                shown = shown,
                approve = { error("No reader in this test") },
                progress = { _, _ -> true },
                complete = { it?.close() },
            )
        return TravelView(null, null, true, true, needsEntry, request, null)
    }

    private fun typeDigit() {
        composeRule.onNodeWithTag("TravelCan").performTextInput(('0'..'9').random().toString())
    }

    @Test
    fun onlyTheLastDigitForTheDisplayedRequestStartsOneRead() {
        var shown = 0
        var starts = 0
        val current = mutableStateOf(requestView(true) { shown++ })
        composeRule.setContent {
            val view = current.value
            RefineIdTheme {
                TravelApprovalDialog(view, onDismiss = {}) { can ->
                    checkNotNull(can).close()
                    starts++
                    view.begin(null)
                }
            }
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_request, "Computer")).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_surname)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_share_session)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.cancel)).assertDoesNotExist()

        repeat(CanSubmission.CAN_DIGITS - 1) { typeDigit() }
        composeRule.runOnIdle {
            assertEquals(0, starts)
            assertEquals(1, shown)
            current.value = requestView(true) { shown++ }
        }
        repeat(CanSubmission.CAN_DIGITS - 1) { typeDigit() }
        composeRule.runOnIdle {
            assertEquals(0, starts)
            assertEquals(2, shown)
        }
        typeDigit()
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).performScrollTo().assertIsDisplayed()
        composeRule.runOnIdle {
            assertEquals(1, starts)
            assertEquals(2, shown)
        }
    }

    @Test
    fun revocationBeforeTheLastDigitPreventsSubmission() {
        val view = requestView(true)
        var started = false
        composeRule.setContent {
            RefineIdTheme {
                TravelApprovalDialog(view, onDismiss = {}) { can ->
                    can?.close()
                    started = true
                }
            }
        }
        repeat(CanSubmission.CAN_DIGITS - 1) { typeDigit() }
        composeRule.runOnIdle { checkNotNull(view.remote).revoke() }
        typeDigit()
        composeRule.runOnIdle { assertFalse(started) }
    }

    @Test
    fun storedAccessWaitsForOneSharingAction() {
        val view = requestView(false)
        var starts = 0
        composeRule.setContent {
            RefineIdTheme {
                TravelApprovalDialog(view, onDismiss = {}) { can ->
                    check(can == null)
                    starts++
                    view.begin(null)
                }
            }
        }
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
        composeRule.runOnIdle { assertEquals(0, starts) }
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).performScrollTo().performClick()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.runOnIdle { assertEquals(1, starts) }
    }

    @Test
    fun coveredUsbImageShowsCancellableProgressWithoutAnotherQuestion() {
        var starts = 0
        val connection = TravelConnection()
        val slot = RappCardLifetime.Insertion(RappCardRoute.Usb(0, true))
        val binding = syntheticPassport().use { checkNotNull(it.binding()) }
        val grant = TravelImageConsent.Grant(connection, slot, null, binding) { true }
        val request =
            TravelApproval(
                "operation",
                "Computer",
                null,
                DocumentPicture.PORTRAIT.fields(),
                shown = {},
                approve = { error("No reader in this test") },
                progress = { _, _ -> true },
                complete = { it?.close() },
            )
        request.images =
            TravelImageConsent(connection, slot, null, request.fields, grant).apply {
                observe(0, cached = true, monitored = true) { true }
            }
        val view = TravelView(null, null, true, true, false, request, null)
        composeRule.setContent {
            RefineIdTheme {
                TravelApprovalDialog(view, onDismiss = {}) { can ->
                    check(can == null)
                    starts++
                }
            }
        }
        composeRule.runOnIdle { assertEquals(1, starts) }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.cancel)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_share_session)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertDoesNotExist()
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
    }

    @Test
    fun finnishDatesFitInTheValueColumnAndTheTypeStaysInTheData() {
        val finnish = Configuration(app.resources.configuration).apply { setLocale(Locale.forLanguageTag("fi-FI")) }
        val view = TravelView(null, null, false, true, false, null, 0L)
        val details = checkNotNull(TravelDetails.validated(syntheticPassport()))
        composeRule.setContent {
            RefineIdTheme {
                CompositionLocalProvider(LocalConfiguration provides finnish) {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        TravelDocumentDetails(details, view) {}
                    }
                }
            }
        }
        composeRule.onNodeWithText("1.1.1990").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("31.12.2030").performScrollTo().assertIsDisplayed()
        assertTrue(details.data.documentType == "TD3")
        details.close()
    }

    @Test
    fun aPassportUsesTheIdentityRowWithoutOfferingCardActions() {
        // The Compose host has no MainActivity to attach an NFC adapter.
        val usb = UsbReaderSnapshot()
        val tap = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
        val travel = TravelController(app.readerController, app.nfcReaderController, { usb }, { tap })
        composeRule.setContent {
            RefineIdTheme {
                MainScreen(
                    snapshot = usb,
                    nfcSnapshot = tap,
                    travel = travel,
                    onRequestPermission = {},
                    hasNfc = true,
                )
            }
        }
        composeRule.onNodeWithText(app.getString(R.string.read_identity_card)).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("TravelDocument").assertDoesNotExist()
        val document = syntheticPassport()
        composeRule.runOnIdle { travel.showPassport(document, usb = false) }
        composeRule.waitUntil(IMAGE_TIMEOUT_MS) { travel.passport != null }
        composeRule.onNodeWithText("EXAMPLE TWO NAMES").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.SIGN_ROW).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.BROWSER_ACTION).assertDoesNotExist()
        composeRule.onNodeWithTag("manageCard").assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performClick()
        composeRule.onNodeWithTag("TravelDetails").assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_portrait)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_signature)).assertIsDisplayed()
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_portrait)).assertDoesNotExist()
        val face = syntheticPassport(DocumentPicture.PORTRAIT)
        val mark = syntheticPassport(DocumentPicture.SIGNATURE)
        composeRule.runOnIdle {
            val current = checkNotNull(travel.passport)
            assertFalse(checkNotNull(travel.view).started)
            val other = syntheticPassport(DocumentPicture.PORTRAIT, "OTHER")
            checkNotNull(TravelDetails.validated(other)).use {
                assertFalse(current.accept(DocumentPicture.PORTRAIT, it))
            }
            assertTrue(current.accept(DocumentPicture.PORTRAIT, checkNotNull(TravelDetails.validated(face))))
        }
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_portrait)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_signature)).assertIsDisplayed()
        composeRule.runOnIdle {
            val current = checkNotNull(travel.passport)
            assertTrue(current.accept(DocumentPicture.SIGNATURE, checkNotNull(TravelDetails.validated(mark))))
        }
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_signature)).assertIsDisplayed()
        composeRule.onNodeWithText("EXAMPLE").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("TWO NAMES").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_type)).assertDoesNotExist()
        assertTrue(travel.passport?.data?.documentType == "TD3")
        composeRule.onNodeWithText("EXAMPLE01").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.BACK_ACTION).performClick()
        composeRule.onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION).performScrollTo().performClick()
        composeRule.onNodeWithText("EXAMPLE TWO NAMES").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.read_identity_card)).performScrollTo().assertIsDisplayed()
        assertTrue(checkNotNull(face.portrait).all { it == 0.toByte() })
        assertTrue(checkNotNull(mark.signature).all { it == 0.toByte() })
    }

    private fun syntheticPassport(
        picture: DocumentPicture? = null,
        number: String = "EXAMPLE01",
    ): TravelResult {
        val fields = picture?.fields() ?: TravelFields(TravelFields.DETAILS)
        val pixel = Bitmap.createBitmap(1, 1, Bitmap.Config.ARGB_8888)
        val jpeg = ByteArrayOutputStream()
        check(pixel.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, jpeg))
        val encoded = ByteArrayOutputStream()
        DataOutputStream(encoded).use { output ->
            listOf(fields.portrait, fields.signature).forEach { selected ->
                output.writeInt(if (selected) jpeg.size() else 0)
                if (selected) jpeg.writeTo(output)
            }
            listOf(
                if (fields.surname) "EXAMPLE" else "",
                if (fields.givenNames) "TWO NAMES" else "",
                if (fields.dateOfBirth) "1990-01-01" else "",
                if (fields.sex) "X" else "",
                "",
                if (fields.nationality) "FIN" else "",
                "FIN",
                "TD3",
                number,
                if (fields.dateOfExpiry) "2030-12-31" else "",
            ).forEach { value ->
                val field = value.encodeToByteArray()
                output.writeInt(field.size)
                output.write(field)
            }
        }
        return checkNotNull(TravelResult.decode(encoded.toByteArray(), fields))
    }

    private companion object {
        const val JPEG_QUALITY = 100
        const val IMAGE_TIMEOUT_MS = 5_000L
    }
}
