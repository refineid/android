// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import fi.refineid.android.R
import fi.refineid.android.RefineIdApplication
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.PersonCardDetails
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
import uniffi.refineid_rapp.RappTravelField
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
            composeRule.onNodeWithText(app.getString(R.string.read_document)).assertDoesNotExist()
        }
        expectMeter(0)
        composeRule.runOnIdle { read.accept(1, READ_STEPS) }
        expectMeter(COMPLETE_PERCENT / READ_STEPS)
        composeRule.runOnIdle { read.accept(READ_STEPS, READ_STEPS) }
        expectMeter(COMPLETE_PERCENT - 1)
        composeRule.runOnIdle {
            meter.clear()
            read.finish(true)
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, COMPLETE_PERCENT)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.read_document)).performScrollTo().assertIsDisplayed()
    }

    @Test
    fun localTravelShowsZeroOnlyOnceTheReadStarts() {
        val tap = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
        val travel = TravelController(app.readerController, app.nfcReaderController, { UsbReaderSnapshot() }, { tap })
        composeRule.setContent {
            RefineIdTheme { TravelDialog(travel, remote = null) }
        }
        val view =
            composeRule.runOnIdle {
                travel.open(null)
                checkNotNull(travel.view)
            }
        composeRule.onNodeWithTag("TravelCan").assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertDoesNotExist()
        composeRule.runOnIdle { view.begin(null) }
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_place)).assertIsDisplayed()
        composeRule.runOnIdle { view.detected = true }
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.runOnIdle { view.percent = HALFWAY_PERCENT }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, HALFWAY_PERCENT)).assertIsDisplayed()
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
            view.percent = HALFWAY_PERCENT
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, HALFWAY_PERCENT)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertDoesNotExist()
    }

    private val identity = checkNotNull(AuthenticationCardIdentity.of("first leaf".encodeToByteArray()))

    private fun requestView(
        needsEntry: Boolean,
        viaNfc: Boolean = false,
        shown: () -> Unit = {},
    ): TravelView {
        val request =
            TravelApproval(
                "operation",
                "Computer",
                identity.takeIf { viaNfc },
                TravelFields(RappTravelField.SURNAME),
                shown = shown,
                approve = { error("No reader in this test") },
                progress = { _, _ -> true },
                complete = { it?.close() },
            )
        if (viaNfc) {
            request.access.begin(request, RappCardLifetime.Insertion(RappCardRoute.Nfc(0L)), TravelConnection())
            return TravelView(null, identity, false, true, needsEntry, request, 0L)
        }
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
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertDoesNotExist()

        repeat(CanSubmission.CAN_DIGITS - 1) { typeDigit() }
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertDoesNotExist()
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
    fun aViewWithoutAnAuthenticatedSourceCannotStartAutomatically() {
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
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).performScrollTo().performClick()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).performScrollTo().assertIsDisplayed()
        composeRule.runOnIdle { assertEquals(1, starts) }
    }

    @Test
    fun pairedNfcReadShowsOnlyTheTapInstructionAndProgress() {
        var starts = 0
        val view = requestView(false, viaNfc = true)
        composeRule.setContent {
            RefineIdTheme {
                TravelApprovalDialog(view, onDismiss = {}) { can ->
                    check(can == null)
                    starts++
                    view.begin(null)
                }
            }
        }
        composeRule.onNodeWithText(app.getString(R.string.travel_request, "Computer")).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_place)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertIsDisplayed()
        composeRule.runOnIdle { assertEquals(1, starts) }
    }

    @Test
    fun coveredUsbImageStartsWithoutADialog() {
        var starts = 0
        val connection = TravelConnection()
        val slot = RappCardLifetime.Insertion(RappCardRoute.Usb(0, true))
        val binding = syntheticDocument().use { checkNotNull(it.binding()) }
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
        request.access.begin(request, slot, connection)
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
        composeRule.onNodeWithText(app.getString(R.string.travel_request, "Computer")).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_meter, 0)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.cancel)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_share_session)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_hold)).assertDoesNotExist()
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
    }

    @Test
    fun finnishDetailsShowExpiryWithoutBirthOrPersonalNumber() {
        val finnish = Configuration(app.resources.configuration).apply { setLocale(Locale.forLanguageTag("fi-FI")) }
        val view = TravelView(null, null, false, true, false, null, 0L)
        val details = checkNotNull(TravelDetails.validated(syntheticDocument()))
        composeRule.setContent {
            RefineIdTheme {
                CompositionLocalProvider(LocalConfiguration provides finnish) {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        TravelDocumentDetails(details, view) {}
                    }
                }
            }
        }
        assertEquals("1990-01-01", details.data.dateOfBirth)
        assertEquals("EXAMPLE02", details.data.personalNumber)
        composeRule.onNodeWithText("1.1.1990").assertDoesNotExist()
        composeRule.onNodeWithText("EXAMPLE02").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_birth)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_personal_number)).assertDoesNotExist()
        composeRule.onNodeWithText("31.12.2030").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_passport)).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_number)).assertDoesNotExist()
        assertTrue(details.data.documentType == "TD3")
        assertTrue(details.data.sex == "X")
        assertEquals("FIN", details.data.nationality)
        assertEquals("FIN", details.data.issuingCountry)
        composeRule.onNodeWithText("FIN").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_nationality_issuer)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_sex)).assertDoesNotExist()
        details.close()
    }

    @Test
    fun centeredImagesUseThemeInkWithoutChangingTheOriginalSignatureOrExportNames() {
        val view = TravelView(null, null, false, true, false, null, 0L)
        val details = checkNotNull(TravelDetails.validated(syntheticDocument()))
        val dark = mutableStateOf(false)
        composeRule.setContent {
            RefineIdTheme(darkTheme = dark.value) {
                val background = MaterialTheme.colorScheme.background
                Column(
                    Modifier
                        .width(
                            TEST_SCREEN_WIDTH_DP.dp,
                        ).background(background)
                        .verticalScroll(rememberScrollState()),
                ) {
                    TravelDocumentDetails(details, view) { picture ->
                        val incoming = checkNotNull(TravelDetails.validated(syntheticDocument(picture)))
                        check(details.accept(picture, incoming))
                    }
                }
            }
        }
        val portrait = composeRule.onNodeWithContentDescription(app.getString(R.string.travel_portrait))
        val signature = composeRule.onNodeWithContentDescription(app.getString(R.string.travel_signature))
        portrait.assertDoesNotExist()
        signature.assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.load_portrait)).performClick()
        portrait.assertIsDisplayed()
        val face = checkNotNull(details.portrait)
        assertEquals(0, Color.alpha(face.bitmap.getPixel(0, 0)))
        val originalPhoto = checkNotNull(TravelImage.decode(face.bytes))
        assertEquals(Color.WHITE, originalPhoto.bitmap.getPixel(0, 0))
        signature.assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.load_signature)).performScrollTo().performClick()
        val photo = portrait.fetchSemanticsNode().boundsInRoot
        val mark = signature.fetchSemanticsNode().boundsInRoot
        val name = composeRule.onNodeWithText("Two Names Example").fetchSemanticsNode().boundsInRoot
        assertTrue(photo.bottom <= mark.top && mark.bottom <= name.top)
        assertEquals(photo.center.x, mark.center.x, 1f)
        assertEquals(mark.center.x, name.center.x, 1f)

        fun inkIsLighter(): Boolean {
            val pixels = signature.performScrollTo().captureToImage().toPixelMap()
            val left = pixels.width / EDGE_DIVISOR
            val middle = pixels.height / 2
            // The baseline extends past both edges of the ink, with room for descenders below.
            val foot = pixels.height - pixels.height / EDGE_DIVISOR
            for (edge in listOf(1, pixels.width - 2)) {
                val paper = pixels[edge, middle]
                assertTrue((foot until pixels.height).any { row -> pixels[edge, row] != paper })
                assertEquals(paper, pixels[edge, pixels.height - 1])
            }
            return pixels[left, middle].luminance() > pixels[pixels.width - left - 1, middle].luminance()
        }
        val image = checkNotNull(details.signature)
        val original = image.bytes.copyOf()
        assertFalse(inkIsLighter())
        composeRule.runOnIdle { dark.value = true }
        assertTrue(inkIsLighter())
        assertTrue(original.contentEquals(image.bytes))
        assertEquals("EXAMPLE TWO NAMES - Signature.jpg", image.fileName(details.data, DocumentPicture.SIGNATURE))
        assertEquals(
            "EXAMPLE TWO NAMES - Portrait.jpg",
            checkNotNull(details.portrait).fileName(details.data, DocumentPicture.PORTRAIT),
        )
        original.fill(0)
        details.close()
    }

    @Test
    fun pairedImageRequestLeavesTheOpenCardPageInPlaceUntilDismissal() {
        val details = PersonCardDetails("Synthetic", "Synthetic", authenticationIdentity = identity)
        val tap =
            NfcReaderSnapshot(
                status = NfcReaderStatus.WAITING_FOR_CARD,
                cardDetails = details,
                travelIdentity = identity,
            )
        val travel = TravelController(app.readerController, app.nfcReaderController, { UsbReaderSnapshot() }, { tap })
        val document = syntheticDocument(automatic = true, format = "TD1")
        val prepared = TravelDetails.foregroundDocument(document)
        val remote = mutableStateOf<TravelApproval?>(null)
        var delivered: TravelResult? = null
        val request =
            TravelApproval(
                "read",
                "Computer",
                identity,
                DocumentPicture.SIGNATURE.fields(),
                shown = {},
                approve = { true },
                progress = { accepted, total -> accepted == VERIFIED_BYTES && accepted == total },
                waiting = { error("unexpected second tap") },
                complete = { delivered = it },
            )
        val insertion = RappCardLifetime.Insertion(RappCardRoute.Nfc(tap.registrationGeneration))
        request.access.begin(request, insertion, TravelConnection())
        composeRule.setContent { RefineIdTheme { TravelDialog(travel, remote.value) } }
        composeRule.runOnIdle {
            travel.open(CardIdentityItem("test", details.holderName, "NFC", details = details))
            checkNotNull(travel.view).details = prepared
        }
        composeRule.runOnIdle { remote.value = request }
        composeRule.onNodeWithText("Two Names Example").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
        composeRule.runOnIdle {
            val reply = checkNotNull(delivered)
            assertTrue(reply.signature.contentEquals(document.signature))
            assertTrue(reply.surname == null && reply.portrait == null)
            val frame = request.prepareDelivery()
            var stopped = false
            frame.onAbort { stopped = true }
            travel.closePage()
            assertTrue(checkNotNull(document.signature).all { it == 0.toByte() })
            assertTrue(stopped)
            reply.close()
        }
    }

    @Test
    fun pairedImageRequestLeavesTheOpenPassportPageInPlaceUntilDismissal() {
        val tap = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
        val travel = TravelController(app.readerController, app.nfcReaderController, { UsbReaderSnapshot() }, { tap })
        val document = syntheticDocument(automatic = true)
        val prepared = TravelDetails.foregroundDocument(document)
        val remote = mutableStateOf<TravelApproval?>(null)
        var delivered: TravelResult? = null
        val request =
            TravelApproval(
                "read",
                "Computer",
                null,
                DocumentPicture.SIGNATURE.fields(),
                shown = {},
                approve = { true },
                progress = { accepted, total -> accepted == VERIFIED_BYTES && accepted == total },
                waiting = { error("unexpected second tap") },
                complete = { delivered = it },
            )
        val insertion = RappCardLifetime.Insertion(RappCardRoute.Nfc(tap.registrationGeneration))
        request.access.begin(request, insertion, TravelConnection())
        composeRule.setContent { RefineIdTheme { TravelDialog(travel, remote.value) } }
        composeRule.runOnIdle {
            travel.showPassport(document, usb = false, prepared = prepared)
            travel.openPassport()
        }
        composeRule.runOnIdle { remote.value = request }
        composeRule.onNodeWithText("Two Names Example").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_share)).assertDoesNotExist()
        composeRule.onNodeWithTag("TravelCan").assertDoesNotExist()
        composeRule.runOnIdle {
            val reply = checkNotNull(delivered)
            assertTrue(reply.signature.contentEquals(document.signature))
            assertTrue(reply.surname == null && reply.portrait == null)
            val frame = request.prepareDelivery()
            var stopped = false
            frame.onAbort { stopped = true }
            travel.clearPassport()
            assertTrue(stopped)
            reply.close()
        }
    }

    @Test
    fun foregroundPassportShowsBothVerifiedImagesWithoutAnotherRead() {
        val tap = NfcReaderSnapshot(status = NfcReaderStatus.WAITING_FOR_CARD)
        val travel = TravelController(app.readerController, app.nfcReaderController, { UsbReaderSnapshot() }, { tap })
        val document = syntheticDocument(automatic = true)
        val prepared = TravelDetails.foregroundDocument(document)
        composeRule.setContent { RefineIdTheme { TravelDialog(travel, remote = null) } }
        composeRule.runOnIdle {
            travel.showPassport(document, usb = false, prepared = prepared)
            travel.openPassport()
        }
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_portrait)).assertIsDisplayed()
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_signature)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_portrait)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.load_signature)).assertDoesNotExist()
        assertEquals(VERIFIED_BYTES, document.verifiedCount)
        composeRule.runOnIdle { travel.clearPassport() }
        assertTrue(checkNotNull(document.portrait).all { it == 0.toByte() })
        assertTrue(checkNotNull(document.signature).all { it == 0.toByte() })
    }

    @Test
    fun anAbsentSignatureDoesNotOfferALoadOrRetryAction() {
        val view = TravelView(null, null, false, true, false, null, 0L)
        val card = TravelDetails.foregroundDocument(syntheticDocument(automatic = true, format = "TD1", absent = true))
        val passport = TravelDetails.foregroundDocument(syntheticDocument(automatic = true, absent = true))
        val usb = checkNotNull(TravelDetails.validated(syntheticDocument(format = "TD1", absent = true)))
        val current = mutableStateOf(card)
        composeRule.setContent {
            RefineIdTheme {
                Column { TravelDocumentDetails(current.value, view) { error("unexpected read") } }
            }
        }
        for (item in listOf(card, passport, usb)) {
            composeRule.runOnIdle {
                current.value = item
                view.details = item
                assertFalse(view.supports(DocumentPicture.SIGNATURE))
            }
            composeRule.onNodeWithText(app.getString(R.string.load_signature)).assertDoesNotExist()
            composeRule.onNodeWithContentDescription(app.getString(R.string.travel_signature)).assertDoesNotExist()
            composeRule.onNodeWithText("Two Names Example").assertIsDisplayed()
        }
        listOf(card, passport, usb).forEach { it.close() }
    }

    @Test
    fun localCardDetailsShowBothVerifiedImagesWithoutAnotherRead() {
        val document = syntheticDocument(automatic = true, format = "TD1", nationality = "EST")
        val finnish = Configuration(app.resources.configuration).apply { setLocale(Locale.forLanguageTag("fi-FI")) }
        val prepared = TravelDetails.foregroundDocument(document)
        val view = TravelView(null, identity, false, true, false, null, 0L)
        composeRule.setContent {
            RefineIdTheme {
                CompositionLocalProvider(LocalConfiguration provides finnish) {
                    Column(Modifier.verticalScroll(rememberScrollState())) {
                        TravelDocumentDetails(prepared, view) { error("unexpected read") }
                    }
                }
            }
        }
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_portrait)).assertIsDisplayed()
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_signature)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_portrait)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.load_signature)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_card_number)).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_passport)).assertDoesNotExist()
        composeRule.onNodeWithText("EST").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("FIN").performScrollTo().assertIsDisplayed()
        assertEquals(VERIFIED_BYTES, document.verifiedCount)
        prepared.close()
        assertTrue(checkNotNull(document.portrait).all { it == 0.toByte() })
        assertTrue(checkNotNull(document.signature).all { it == 0.toByte() })
    }

    @Test
    fun unsupportedAutomaticImageLeavesVerifiedTextAndTheOtherImageAvailable() {
        val document = syntheticDocument(automatic = true)
        checkNotNull(document.portrait).fill(0)
        val prepared = TravelDetails.foregroundDocument(document)
        val view = TravelView(null, null, false, true, false, null, 0L)
        composeRule.setContent {
            RefineIdTheme {
                Column { TravelDocumentDetails(prepared, view) { error("unexpected read") } }
            }
        }
        composeRule.onNodeWithText(app.getString(R.string.load_portrait)).assertIsDisplayed()
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_signature)).assertIsDisplayed()
        composeRule.onNodeWithText("Two Names Example").assertIsDisplayed()
        assertTrue(document.verifiedCount == null)
        prepared.close()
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
        composeRule.onNodeWithText(app.getString(R.string.read_document)).performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag("TravelDocument").assertDoesNotExist()
        val document = syntheticDocument()
        composeRule.runOnIdle { travel.showPassport(document, usb = false) }
        composeRule.waitUntil(IMAGE_TIMEOUT_MS) { travel.passport != null }
        composeRule.onNodeWithTag("TravelDetails").assertIsDisplayed()
        composeRule.runOnIdle { travel.closePage() }
        composeRule.onNodeWithTag("RappPairingRow").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText("EXAMPLE TWO NAMES").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.SIGN_ROW).assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.BROWSER_ACTION).assertDoesNotExist()
        composeRule.onNodeWithTag("manageCard").assertDoesNotExist()
        composeRule.onNodeWithTag(UiAutomationIds.IDENTITY_ROW).performClick()
        composeRule.onNodeWithTag("TravelDetails").assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_portrait)).assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.load_signature)).assertIsDisplayed()
        composeRule.onNodeWithContentDescription(app.getString(R.string.travel_portrait)).assertDoesNotExist()
        val face = syntheticDocument(DocumentPicture.PORTRAIT)
        val mark = syntheticDocument(DocumentPicture.SIGNATURE)
        composeRule.runOnIdle {
            val current = checkNotNull(travel.passport)
            assertFalse(checkNotNull(travel.view).started)
            val other = syntheticDocument(DocumentPicture.PORTRAIT, "OTHER")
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
        composeRule.onNodeWithText("Two Names Example").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithText(app.getString(R.string.travel_surname)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_given_names)).assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.travel_type)).assertDoesNotExist()
        assertTrue(travel.passport?.data?.documentType == "TD3")
        composeRule.onNodeWithText("EXAMPLE01").performScrollTo().assertIsDisplayed()
        composeRule.onNodeWithTag(UiAutomationIds.BACK_ACTION).performClick()
        composeRule.onNodeWithTag(UiAutomationIds.FORGET_IDENTITY_ACTION).performScrollTo().performClick()
        composeRule.onNodeWithText("EXAMPLE TWO NAMES").assertDoesNotExist()
        composeRule.onNodeWithText(app.getString(R.string.read_document)).performScrollTo().assertIsDisplayed()
        assertTrue(checkNotNull(face.portrait).all { it == 0.toByte() })
        assertTrue(checkNotNull(mark.signature).all { it == 0.toByte() })
    }

    private fun syntheticDocument(
        picture: DocumentPicture? = null,
        number: String = "EXAMPLE01",
        automatic: Boolean = false,
        format: String = "TD3",
        nationality: String = "FIN",
        absent: Boolean = false,
    ): TravelResult {
        val fields = picture?.fields() ?: TravelFields(if (automatic) TravelFields.ALL else TravelFields.DETAILS)
        val pixel =
            if (fields.signature) {
                Bitmap.createBitmap(intArrayOf(Color.BLACK, Color.WHITE), 2, 1, Bitmap.Config.ARGB_8888)
            } else {
                Bitmap.createBitmap(intArrayOf(Color.WHITE), 1, 1, Bitmap.Config.ARGB_8888)
            }
        val jpeg = ByteArrayOutputStream()
        check(pixel.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, jpeg))
        val encoded = ByteArrayOutputStream()
        DataOutputStream(encoded).use { output ->
            if (automatic) output.writeInt(VERIFIED_BYTES)
            if (automatic || fields.mask == TravelFields.DETAILS) output.writeByte(if (absent) 1 else 0)
            listOf(fields.portrait, fields.signature && !absent).forEach { selected ->
                output.writeInt(if (selected) jpeg.size() else 0)
                if (selected) jpeg.writeTo(output)
            }
            listOf(
                if (fields.surname) "EXAMPLE" else "",
                if (fields.givenNames) "TWO NAMES" else "",
                if (fields.dateOfBirth) "1990-01-01" else "",
                if (fields.sex) "X" else "",
                if (fields.personalNumber) "EXAMPLE02" else "",
                if (fields.nationality) nationality else "",
                "FIN",
                format,
                number,
                if (fields.dateOfExpiry) "2030-12-31" else "",
            ).forEach { value ->
                val field = value.encodeToByteArray()
                output.writeInt(field.size)
                output.write(field)
            }
        }
        val reply = encoded.toByteArray()
        return checkNotNull(
            when {
                !automatic -> TravelResult.decode(reply, fields)
                format == "TD1" -> TravelResult.decodeCard(reply, identity, fields, automatic = true)
                else -> TravelResult.decodePassport(reply, extended = true)
            },
        )
    }

    private companion object {
        const val JPEG_QUALITY = 100
        const val VERIFIED_BYTES = 4096
        const val IMAGE_TIMEOUT_MS = 5_000L
    }
}

private const val READ_STEPS = 4
private const val COMPLETE_PERCENT = 100
private const val HALFWAY_PERCENT = COMPLETE_PERCENT / 2
private const val EDGE_DIVISOR = 4

private const val TEST_SCREEN_WIDTH_DP = 240
