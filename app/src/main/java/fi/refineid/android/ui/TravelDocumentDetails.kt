// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.graphics.Color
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

/** The same checked document fields and image order as the macOS travel page. */
@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelDocumentDetails(
    details: TravelDetails,
    view: TravelView,
    load: (DocumentPicture) -> Unit,
) {
    Row(
        Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(ROW_ITEM_SPACING),
        verticalAlignment = Alignment.Top,
    ) {
        DocumentPicture.entries.forEach { picture ->
            val portrait = picture == DocumentPicture.PORTRAIT
            if (portrait || !details.signatureMissing) {
                val image = if (portrait) details.portrait else details.signature
                Column(Modifier.weight(ROW_LABEL_WEIGHT), horizontalAlignment = Alignment.CenterHorizontally) {
                    when {
                        image != null -> {
                            val label = if (portrait) R.string.travel_portrait else R.string.travel_signature
                            TravelPicture(image, stringResource(label), portrait)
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
        }
    }
    DocumentFields(details.data)
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun DocumentFields(data: TravelResult) {
    val locale = LocalConfiguration.current.locales[0]
    val date = remember(locale) { DateTimeFormatter.ofLocalizedDate(FormatStyle.LONG).withLocale(locale) }
    val rows = mutableListOf<Pair<Int, String>>()
    data.surname?.let { rows.add(R.string.travel_surname to it) }
    data.givenNames?.let { rows.add(R.string.travel_given_names to it) }
    data.dateOfBirth?.let { rows.add(R.string.travel_birth to date.format(LocalDate.parse(it))) }
    data.sex?.let {
        val label =
            when (it) {
                "F" -> R.string.travel_female
                "M" -> R.string.travel_male
                else -> R.string.travel_unspecified
            }
        rows.add(R.string.travel_sex to stringResource(label))
    }
    data.personalNumber?.let { rows.add(R.string.travel_personal_number to it) }
    if (data.nationality != null && data.nationality == data.issuingCountry) {
        rows.add(R.string.travel_nationality_issuer to data.nationality)
    } else {
        data.nationality?.let { rows.add(R.string.travel_nationality to it) }
        data.issuingCountry?.let { rows.add(R.string.travel_issuer to it) }
    }
    data.documentType?.let {
        val label = if (it == "TD3") R.string.travel_passport else R.string.travel_card
        rows.add(R.string.travel_type to stringResource(label))
    }
    data.documentNumber?.let { rows.add(R.string.travel_number to it) }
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
    label: String,
    portrait: Boolean,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var menu by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<Boolean?>(null) }
    Box {
        val modifier =
            Modifier
                .fillMaxWidth()
                .heightIn(max = if (portrait) 210.dp else 84.dp)
                .clip(RoundedCornerShape(8.dp))
                .then(if (portrait) Modifier else Modifier.background(Color.White).padding(6.dp))
                .combinedClickable(onClick = { menu = true }, onLongClick = { menu = true })
        Image(image.bitmap.asImageBitmap(), label, modifier)
        DropdownMenu(expanded = menu, onDismissRequest = { menu = false }) {
            DropdownMenuItem(text = { Text(stringResource(android.R.string.copy)) }, onClick = {
                menu = false
                TravelImageProvider.copy(context, image)
            })
            DropdownMenuItem(text = { Text(stringResource(R.string.travel_save)) }, onClick = {
                menu = false
                val export = image.bytes.copyOf()
                scope.launch {
                    try {
                        saved =
                            withContext(Dispatchers.IO) {
                                runCatching { saveTravelImage(context, image, export) }.getOrDefault(false)
                            }
                    } finally {
                        export.fill(0)
                    }
                }
            })
        }
    }
    saved?.let { Text(stringResource(if (it) R.string.travel_saved else R.string.access_failed)) }
}
