// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Person
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import fi.refineid.android.R
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.rapp.TravelApproval
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelDialog(
    controller: TravelController,
    remote: TravelApproval?,
) {
    LaunchedEffect(remote) {
        if (remote != null) {
            controller.open(null, remote)
        } else if (controller.view?.remote != null) {
            controller.dismiss()
        }
    }
    DisposableEffect(controller) { onDispose(controller::dismiss) }
    val view = controller.view ?: return
    key(view) {
        val scope = rememberCoroutineScope()
        val entry = remember { TextFieldState() }
        DisposableEffect(view) { onDispose { entry.clearText() } }
        AlertDialog(
            onDismissRequest = controller::dismiss,
            properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
            title = { Text(view.title ?: stringResource(R.string.travel_read)) },
            text = {
                Column(
                    Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    view.remote?.let { request ->
                        LaunchedEffect(request) { request.shown() }
                        Text(stringResource(R.string.travel_request, request.requester))
                        Text(disclosure(request.fields))
                    }
                    val details = view.details
                    when {
                        details != null -> {
                            TravelImages(details)
                        }

                        view.failed -> {
                            Text(stringResource(R.string.access_failed))
                        }

                        !view.canRead -> {
                            if (view.title == null) Text(stringResource(R.string.unavailable))
                        }

                        view.started -> {
                            TravelReading(view)
                        }

                        else -> {
                            if (view.needsEntry) CanField(entry, "TravelCan")
                            if (view.usb) Text(stringResource(R.string.usb_reader))
                            OutlinedButton(
                                enabled = !view.needsEntry || CanSubmission.isComplete(entry.text),
                                onClick = {
                                    scope.launch {
                                        if (view.started) return@launch
                                        if (view.needsEntry && !CanSubmission.isComplete(entry.text)) return@launch
                                        val can = if (view.needsEntry) CanSubmission.from(entry.text) else null
                                        entry.clearText()
                                        controller.start(view, can)
                                    }
                                },
                            ) {
                                if (view.remote != null) {
                                    Text(stringResource(R.string.travel_share))
                                } else {
                                    Box {
                                        Icon(
                                            Icons.Outlined.Person,
                                            stringResource(R.string.travel_read),
                                            Modifier.size(100.dp),
                                        )
                                        if (!view.usb) {
                                            Icon(
                                                painterResource(R.drawable.ic_contactless),
                                                stringResource(R.string.nfc),
                                                Modifier.size(30.dp).align(Alignment.TopEnd),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = controller::dismiss) {
                    Text(stringResource(if (view.details != null) R.string.ok else R.string.cancel))
                }
            },
        )
    }
}

@Composable
private fun disclosure(fields: TravelFields): String {
    val labels = mutableListOf<String>()
    if (fields.portrait) labels.add(stringResource(R.string.travel_portrait))
    if (fields.signature) labels.add(stringResource(R.string.travel_signature))
    if (fields.name) labels.add(stringResource(R.string.travel_name))
    if (fields.number) labels.add(stringResource(R.string.travel_number))
    return labels.joinToString("\n")
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun TravelReading(view: TravelView) {
    Text(stringResource(if (view.detected || view.usb) R.string.travel_hold else R.string.travel_place))
    view.percent?.let { percent ->
        LinearProgressIndicator(progress = { percent.toFloat() / TravelObserver.FULL_PERCENT })
        Text(stringResource(R.string.travel_meter, percent))
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun TravelImages(details: TravelDetails) {
    details.data.name?.let { Text(it) }
    details.data.number?.let { Text(it) }
    details.portrait?.let { TravelPicture(it, stringResource(R.string.travel_portrait)) }
    details.signature?.let { TravelPicture(it, stringResource(R.string.travel_signature)) }
    if (details.signature == null && details.portrait == null) Text(stringResource(R.string.travel_unavailable))
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun TravelPicture(
    image: TravelImage,
    label: String,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var menu by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<Boolean?>(null) }
    Box {
        val modifier =
            Modifier
                .fillMaxWidth()
                .heightIn(max = 256.dp)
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
