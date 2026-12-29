// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.ColorMatrix
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import fi.refineid.android.R
import fi.refineid.android.core.TravelResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

private val PORTRAIT_WIDTH = 156.dp
private val PORTRAIT_HEIGHT = 192.dp
private val SIGNATURE_WIDTH = 192.dp
private val SIGNATURE_HEIGHT = 68.dp
private const val SIGNATURE_BASELINE = 0.9f
private val NAME_WORD = Regex("""\p{L}[\p{L}\p{M}]*""")

/** Only this heading puts all given names before the surname. Keep the document's separators. */
internal fun travelDetailName(
    givenNames: String?,
    surname: String?,
): String {
    val name = listOfNotNull(givenNames, surname).joinToString(" ").trim()
    return NAME_WORD.replace(name) { match ->
        val word = match.value
        if (word.any(Char::isLowerCase)) word else word.lowercase().replaceFirstChar { it.titlecase() }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelDocumentDetails(
    details: TravelDetails,
    view: TravelView,
    load: (DocumentPicture) -> Unit,
) {
    Column(
        Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(SECTION_ITEM_SPACING),
    ) {
        DocumentPicture.entries.forEach { picture ->
            val portrait = picture == DocumentPicture.PORTRAIT
            if (portrait || !details.signatureMissing) {
                val image = if (portrait) details.portrait else details.signature
                when {
                    image != null -> {
                        TravelPicture(image, picture, details.data)
                    }

                    view.loading == picture -> {
                        TravelReading(view)
                    }

                    else -> {
                        val label = if (portrait) R.string.load_portrait else R.string.load_signature
                        TextButton(onClick = { load(picture) }, enabled = !view.started) {
                            Text(stringResource(label))
                        }
                    }
                }
            }
        }
        val name = remember(details) { travelDetailName(details.data.givenNames, details.data.surname) }
        if (name.isNotBlank()) {
            Text(name, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
        }
    }
    DocumentFields(details.data)
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun DocumentFields(data: TravelResult) {
    val locale = LocalConfiguration.current.locales[0]
    val date =
        remember(locale) {
            if (locale.language == "fi") {
                DateTimeFormatter.ofPattern("d.M.yyyy", locale)
            } else {
                DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM).withLocale(locale)
            }
        }
    val rows = mutableListOf<Pair<Int, String>>()
    data.dateOfBirth?.let { rows.add(R.string.travel_birth to date.format(LocalDate.parse(it))) }
    data.personalNumber?.let { rows.add(R.string.travel_personal_number to it) }
    if (data.nationality != null && data.nationality == data.issuingCountry) {
        if (locale.language != "fi" || data.nationality != "FIN") {
            rows.add(R.string.travel_nationality_issuer to data.nationality)
        }
    } else {
        data.nationality?.let { rows.add(R.string.travel_nationality to it) }
        data.issuingCountry?.let { rows.add(R.string.travel_issuer to it) }
    }
    data.documentNumber?.let { number ->
        val label =
            when (data.documentType) {
                "TD1" -> R.string.travel_card_number
                "TD3" -> R.string.travel_passport
                else -> R.string.travel_number
            }
        rows.add(label to number)
    }
    data.dateOfExpiry?.let { rows.add(R.string.travel_expiry to date.format(LocalDate.parse(it))) }
    NavigationGroup {
        rows.forEachIndexed { index, (label, value) ->
            if (index != 0) HorizontalDivider()
            Row(
                Modifier.fillMaxWidth().padding(ROW_HORIZONTAL_PADDING, ROW_VERTICAL_PADDING),
                horizontalArrangement = Arrangement.spacedBy(ROW_ITEM_SPACING),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(label),
                    modifier = Modifier.weight(ROW_LABEL_WEIGHT),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(value, Modifier.weight(ROW_LABEL_WEIGHT), textAlign = TextAlign.End)
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun TravelPicture(
    image: TravelImage,
    picture: DocumentPicture,
    data: TravelResult,
) {
    val portrait = picture == DocumentPicture.PORTRAIT
    val label = stringResource(if (portrait) R.string.travel_portrait else R.string.travel_signature)
    val ink = MaterialTheme.colorScheme.onBackground
    val filter = if (portrait) null else remember(ink) { signatureInk(ink) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var menu by remember { mutableStateOf(false) }
    var saveFailed by remember(image) { mutableStateOf(false) }
    Box(
        Modifier
            .then(if (portrait) Modifier.clip(RoundedCornerShape(8.dp)) else Modifier)
            .combinedClickable(onClick = { menu = true }, onLongClick = { menu = true })
            .then(if (portrait) Modifier else Modifier.signatureLine(MaterialTheme.colorScheme.outline)),
    ) {
        val modifier =
            Modifier
                .sizeIn(
                    maxWidth = if (portrait) PORTRAIT_WIDTH else SIGNATURE_WIDTH,
                    maxHeight = if (portrait) PORTRAIT_HEIGHT else SIGNATURE_HEIGHT,
                ).aspectRatio(image.bitmap.width.toFloat() / image.bitmap.height)
        Image(image.bitmap.asImageBitmap(), label, modifier, colorFilter = filter)
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(text = { Text(stringResource(android.R.string.copy)) }, onClick = {
                menu = false
                TravelImageProvider.copy(context, image)
            })
            DropdownMenuItem(text = { Text(stringResource(R.string.travel_save)) }, onClick = {
                menu = false
                val fileName = image.fileName(data, picture)
                val export = image.bytes.copyOf()
                scope.launch {
                    try {
                        val saved =
                            withContext(Dispatchers.IO) {
                                runCatching { saveTravelImage(context, image, fileName, export) }.getOrDefault(false)
                            }
                        saveFailed = !saved
                        if (saved) Toast.makeText(context, R.string.travel_saved, Toast.LENGTH_SHORT).show()
                    } finally {
                        export.fill(0)
                    }
                }
            })
        }
    }
    if (saveFailed) Text(stringResource(R.string.access_failed))
}

/** Extend the line past the ink and leave room below it for descenders. */
private fun Modifier.signatureLine(color: Color): Modifier =
    drawBehind {
        val baseline = size.height * SIGNATURE_BASELINE
        drawLine(color, Offset(0f, baseline), Offset(size.width, baseline), strokeWidth = 1.dp.toPx())
    }.padding(horizontal = ROW_ITEM_SPACING)

private const val CHANNEL_MAX = 255f
private const val RED_LUMA = 0.2126f
private const val GREEN_LUMA = 0.7152f
private const val BLUE_LUMA = 0.0722f

/** Draw the theme ink with opacity from inverse luminance. White paper becomes transparent. */
private fun signatureInk(ink: Color): ColorFilter {
    val red = floatArrayOf(0f, 0f, 0f, 0f, ink.red * CHANNEL_MAX)
    val green = floatArrayOf(0f, 0f, 0f, 0f, ink.green * CHANNEL_MAX)
    val blue = floatArrayOf(0f, 0f, 0f, 0f, ink.blue * CHANNEL_MAX)
    val alpha = floatArrayOf(-RED_LUMA, -GREEN_LUMA, -BLUE_LUMA, 1f, 0f)
    return ColorFilter.colorMatrix(ColorMatrix(red + green + blue + alpha))
}
