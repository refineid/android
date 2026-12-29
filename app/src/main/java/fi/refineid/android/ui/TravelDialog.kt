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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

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
            controller.closePage()
        }
    }
    DisposableEffect(controller) { onDispose(controller::dismiss) }
    val view = controller.view
    if (view?.remote != null) {
        key(view) { TravelApprovalDialog(controller, view, view.remote) }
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
            TravelEntry(controller, view, rememberCoroutineScope())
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
            // Opening the identity is the local read action. Never share these fields.
            TravelReading(view)
            LaunchedEffect(view) { controller.start(view, null) }
        }
    }
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
internal fun TravelApprovalDialog(
    controller: TravelController,
    view: TravelView,
    request: TravelApproval,
) {
    val scope = rememberCoroutineScope()
    AlertDialog(
        onDismissRequest = controller::closePage,
        properties = DialogProperties(securePolicy = SecureFlagPolicy.SecureOn),
        title = { Text(stringResource(R.string.travel_request, request.requester)) },
        text = {
            Column(
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(ROW_ITEM_SPACING),
            ) {
                val covered = request.images?.covered == true
                LaunchedEffect(request) {
                    withFrameNanos {}
                    if (controller.view === view && request.active) {
                        request.shown()
                        if (covered) controller.start(view, null)
                    }
                }
                Text(disclosure(request.fields))
                if (request.images?.includesImages == true) {
                    Text(stringResource(R.string.travel_images_on_demand, request.requester))
                }
                when {
                    !view.canRead -> Text(stringResource(R.string.unavailable))
                    view.started || covered -> TravelReading(view)
                    else -> TravelEntry(controller, view, scope)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = controller::closePage) { Text(stringResource(R.string.cancel)) }
        },
    )
}

@Suppress("FunctionName", "ktlint:standard:function-naming")
@Composable
private fun TravelEntry(
    controller: TravelController,
    view: TravelView,
    scope: CoroutineScope,
) {
    val entry = remember { TextFieldState() }
    DisposableEffect(view) { onDispose { entry.clearText() } }
    if (view.needsEntry) CanField(entry, "TravelCan")
    OutlinedButton(
        enabled = !view.needsEntry || CanSubmission.isComplete(entry.text),
        onClick = {
            scope.launch {
                if (view.started || (view.needsEntry && !CanSubmission.isComplete(entry.text))) return@launch
                val can = if (view.needsEntry) CanSubmission.from(entry.text) else null
                entry.clearText()
                controller.start(view, can, view.requestedPicture)
            }
        },
    ) {
        val label =
            when (view.requestedPicture) {
                DocumentPicture.PORTRAIT -> {
                    R.string.load_portrait
                }

                DocumentPicture.SIGNATURE -> {
                    R.string.load_signature
                }

                null -> {
                    when {
                        view.remote == null -> R.string.read_identity_card
                        view.remote.images?.includesImages == true -> R.string.travel_share_session
                        else -> R.string.travel_share
                    }
                }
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
