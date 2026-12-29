// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import fi.refineid.android.R
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.rapp.TravelApproval
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelDialog(
    controller: TravelController,
    remote: TravelApproval?,
) {
    LaunchedEffect(remote) {
        if (remote != null) {
            if (!controller.shareDocument(remote)) controller.open(null, remote)
        } else if (controller.view?.remote != null) {
            controller.closePage()
        }
    }
    DisposableEffect(controller) { onDispose(controller::dismiss) }
    val view = controller.view
    if (view?.remote != null) {
        if (view.remote !== remote) return
        key(view) {
            TravelApprovalDialog(
                view = view,
                onDismiss = { if (controller.view === view) controller.closePage() },
                start = { controller.start(view, it) },
            )
        }
    } else if (view != null) {
        Dialog(
            onDismissRequest = controller::closePage,
            properties =
                DialogProperties(
                    usePlatformDefaultWidth = false,
                    securePolicy = SecureFlagPolicy.SecureOn,
                ),
        ) {
            key(view) {
                SubScreen(
                    title = stringResource(R.string.travel_title),
                    tag = "TravelDetails",
                    onBack = controller::closePage,
                ) {
                    LocalIdentityDetails(controller, view)
                }
            }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun LocalIdentityDetails(
    controller: TravelController,
    view: TravelView,
) {
    val details = view.details
    when {
        view.canRead && !view.started && view.needsEntry -> {
            LocalTravelEntry(controller, view)
        }

        details != null -> {
            val scope = rememberCoroutineScope()
            TravelDocumentDetails(details, view) { picture ->
                scope.launch { controller.start(view, null, picture) }
            }
            if (view.failed) Text(stringResource(R.string.card_read_failed))
        }

        view.failed -> {
            Text(stringResource(R.string.access_failed))
        }

        !view.canRead -> {
            Text(stringResource(R.string.travel_unavailable))
        }

        view.started -> {
            TravelReading(view)
        }

        else -> {
            // Opening the identity is the local read action.
            TravelReading(view)
            LaunchedEffect(view) { controller.start(view, null) }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelApprovalDialog(
    view: TravelView,
    onDismiss: () -> Unit,
    start: suspend (CanSubmission?) -> Unit,
) {
    val request = checkNotNull(view.remote)
    val automatic = remember(view) { view.canRead && !view.needsEntry && request.access.automatic(request) }
    if (automatic) {
        LaunchedEffect(view) {
            if (!view.authorized || !request.access.automatic(request)) {
                request.revoke()
                return@LaunchedEffect
            }
            // Section 9.4 marks use of the paired grant with the same progress event.
            request.shown()
            start(null)
        }
        if (!view.usb && view.started) {
            AlertDialog(
                onDismissRequest = onDismiss,
                properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
                text = {
                    Column(
                        Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(ROW_ITEM_SPACING),
                    ) {
                        TravelReading(view)
                    }
                },
                confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) } },
            )
        }
        return
    }
    val asksCan = view.canRead && !view.started && view.needsEntry
    val entry = remember(view) { TextFieldState() }
    DisposableEffect(view) { onDispose { entry.clearText() } }
    val scope = rememberCoroutineScope()
    val share: () -> Unit = {
        scope.launch {
            if (!view.started && !view.needsEntry) start(null)
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(R.string.travel_request, request.requester)) },
        text = {
            Column(
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(ROW_ITEM_SPACING),
            ) {
                LaunchedEffect(view) {
                    withFrameNanos {}
                    if (!request.active) return@LaunchedEffect
                    request.shown()
                    // Observe only readiness. Keep the read alive when progress replaces the field.
                    snapshotFlow { view.needsEntry && CanSubmission.isComplete(entry.text) }.first { it }
                    if (!view.authorized || view.started) {
                        entry.clearText()
                        return@LaunchedEffect
                    }
                    val can = CanSubmission.from(entry.text)
                    entry.clearText()
                    start(can)
                }
                Text(disclosure(request.fields))
                if (request.images?.includesImages == true) {
                    Text(stringResource(R.string.travel_images_on_demand, request.requester))
                }
                when {
                    !view.canRead -> {
                        Text(stringResource(R.string.unavailable))
                    }

                    view.started -> {
                        TravelReading(view)
                    }

                    asksCan -> {
                        CanField(entry, "TravelCan")
                    }

                    else -> {
                        val label =
                            if (request.images?.includesImages == true) {
                                R.string.travel_share_session
                            } else {
                                R.string.travel_share
                            }
                        OutlinedButton(onClick = share) { Text(stringResource(label)) }
                    }
                }
            }
        },
        confirmButton = {
            if (!asksCan) TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun LocalTravelEntry(
    controller: TravelController,
    view: TravelView,
) {
    val scope = rememberCoroutineScope()
    val entry = remember { TextFieldState() }
    DisposableEffect(view) { onDispose { entry.clearText() } }
    CanField(entry, "TravelCan")
    OutlinedButton(
        enabled = CanSubmission.isComplete(entry.text),
        onClick = {
            scope.launch {
                if (view.started || !CanSubmission.isComplete(entry.text)) return@launch
                val can = CanSubmission.from(entry.text)
                entry.clearText()
                controller.start(view, can, view.requestedPicture)
            }
        },
    ) {
        val label =
            when (view.requestedPicture) {
                DocumentPicture.PORTRAIT -> R.string.load_portrait
                DocumentPicture.SIGNATURE -> R.string.load_signature
                null -> R.string.read_document
            }
        Text(stringResource(label))
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun disclosure(fields: TravelFields): String {
    val labels = travelDisclosureLabels(fields).map { stringResource(it) }
    return labels.joinToString("\n")
}

internal fun travelDisclosureLabels(fields: TravelFields): List<Int> {
    val labels = mutableListOf<Int>()
    if (fields.portrait) labels.add(R.string.travel_portrait)
    if (fields.signature) labels.add(R.string.travel_signature)
    if (fields.surname) labels.add(R.string.travel_surname)
    if (fields.givenNames) labels.add(R.string.travel_given_names)
    if (fields.dateOfBirth) labels.add(R.string.travel_birth)
    if (fields.sex) labels.add(R.string.travel_sex)
    if (fields.personalNumber) labels.add(R.string.travel_personal_number)
    if (fields.nationality) labels.add(R.string.travel_nationality)
    if (fields.issuingCountry) labels.add(R.string.travel_issuer)
    if (fields.documentType) labels.add(R.string.travel_type)
    if (fields.documentNumber) labels.add(R.string.travel_number)
    if (fields.dateOfExpiry) labels.add(R.string.travel_expiry)
    return labels
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelReading(view: TravelView) {
    if (!view.usb) {
        Text(stringResource(if (view.detected) R.string.travel_hold else R.string.travel_place))
    }
    DocumentProgress(view.percent)
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun DocumentProgress(percent: Int) {
    LinearProgressIndicator(progress = { percent.toFloat() / TravelObserver.FULL_PERCENT })
    Text(stringResource(R.string.travel_meter, percent))
}
