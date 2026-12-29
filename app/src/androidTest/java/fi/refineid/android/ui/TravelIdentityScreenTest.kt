// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.graphics.Bitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import fi.refineid.android.R
import fi.refineid.android.RefineIdApplication
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelResult
import fi.refineid.android.usb.UsbReaderSnapshot
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

@RunWith(AndroidJUnit4::class)
internal class TravelIdentityScreenTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val app: RefineIdApplication = ApplicationProvider.getApplicationContext()

    @Test
    fun aPassportUsesTheIdentityRowWithoutOfferingCardActions() {
        val travel = TravelController(app.readerController, app.nfcReaderController)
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
        composeRule.onNodeWithText(app.getString(R.string.travel_passport)).performScrollTo().assertIsDisplayed()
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
                if (fields.dateOfExpiry) "2030-01-01" else "",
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
