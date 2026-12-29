// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.rapp

import android.content.Context
import android.content.res.Resources
import androidx.annotation.StringRes
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import fi.refineid.android.R
import fi.refineid.android.core.Pin1Submission
import fi.refineid.android.core.Pin2Submission

internal enum class RappAuthAction {
    BROWSER_AUTH,
    DOCUMENT_SIGN,
    TRAVEL,
}

internal sealed interface RappAuthRequest {
    val requestId: String
    val requester: String
    val action: RappAuthAction
    val onDenied: () -> Unit

    /** Called once the PIN prompt is on screen (RAPP v26.11.2 section 8.2 item 3). */
    val onShown: () -> Unit

    /** Set when this prompt asks again after a wrong PIN (RAPP v26.11.2 section 10.2). */
    val wrongPin: RappCardAnswer.WrongPin?

    data class BrowserAuth(
        override val requestId: String,
        override val requester: String,
        val onApproved: (Pin1Submission) -> Unit,
        override val onDenied: () -> Unit,
        override val onShown: () -> Unit,
        override val wrongPin: RappCardAnswer.WrongPin? = null,
        val origin: String? = null,
    ) : RappAuthRequest {
        override val action: RappAuthAction get() = RappAuthAction.BROWSER_AUTH

        override fun toString(): String = "BrowserAuth"
    }

    data class DocumentSign(
        override val requestId: String,
        override val requester: String,
        /** Every document the approval signs, in signing order. */
        val documentNames: List<String>,
        /** The files the one document holds when it is a package, in container order; empty otherwise. */
        val containedFiles: List<String> = emptyList(),
        val onApproved: (Pin2Submission) -> Unit,
        override val onDenied: () -> Unit,
        override val onShown: () -> Unit,
        override val wrongPin: RappCardAnswer.WrongPin? = null,
    ) : RappAuthRequest {
        override val action: RappAuthAction get() = RappAuthAction.DOCUMENT_SIGN
    }
}

internal data class RappCardTapPrompt(
    val requestId: String,
    val requester: String,
    val action: RappAuthAction,
    val onCancel: () -> Unit,
)

/** A credential request waiting for the keyguard (ADR 0040). */
internal data class RappUnlockWait(
    val action: RappAuthAction,
    val requestId: String,
    val requester: String,
)

/**
 * Rendezvous between incoming RAPP proxy events, notifications, and Compose UI.
 */
internal class RappAuthorizationInbox(
    private val context: Context,
    private val reserveTravel: (Boolean) -> Unit = {},
) {
    private val notificationManager = RappNotificationManager(context)

    var isForeground by mutableStateOf(false)
        private set

    val travelCan = TravelCanSession()

    var travel by mutableStateOf<TravelApproval?>(null)
        private set

    fun askTravel(request: TravelApproval) {
        reserveTravel(true)
        travel = request
        if (!isForeground) {
            notificationManager.postAuthorizationNotification(
                request.requestId,
                context.getString(R.string.travel_request, request.requester),
            )
        }
    }

    private fun cancelTravel() {
        travel?.revoke()
        travel = null
        reserveTravel(false)
        notificationManager.dismissNotification()
    }

    var currentRequest by mutableStateOf<RappAuthRequest?>(null)
        private set

    var currentTapPrompt by mutableStateOf<RappCardTapPrompt?>(null)
        private set

    /** A message for the holder about a request that ended on the phone. */
    var currentNotice by mutableStateOf<Int?>(null)
        private set

    /** The request waiting for the holder to unlock the phone, if one is. */
    var currentUnlockWait: RappUnlockWait? = null
        private set

    fun updateForeground(foreground: Boolean) {
        isForeground = foreground
        if (!foreground) {
            travelCan.background()
            if (travel != null) cancelTravel()
        }
        if (foreground && currentUnlockWait == null) {
            notificationManager.dismissNotification()
        } else {
            currentRequest?.let {
                notificationManager.postAuthorizationNotification(it.requestId, rappRequestText(context.resources, it))
            } ?: currentTapPrompt?.let {
                notificationManager.postAuthorizationNotification(it.requestId, tapPromptText(it), waitsOnCard = true)
            } ?: currentUnlockWait?.let {
                postUnlockWait(it)
            }
        }
    }

    fun askBrowserAuth(
        requestId: String,
        requester: String,
        onApproved: (Pin1Submission) -> Unit,
        onDenied: () -> Unit,
        onShown: () -> Unit = {},
        wrongPin: RappCardAnswer.WrongPin? = null,
        origin: String? = null,
    ) {
        val req =
            RappAuthRequest
                .BrowserAuth(
                    requestId = requestId,
                    requester = requester,
                    wrongPin = wrongPin,
                    origin = origin,
                    onApproved = { pin1 ->
                        notificationManager.dismissNotification()
                        currentRequest = null
                        onApproved(pin1)
                    },
                    onDenied = {
                        notificationManager.dismissNotification()
                        currentRequest = null
                        onDenied()
                    },
                    onShown = onShown,
                ).forDisplay()
        currentRequest = req
        if (!isForeground) {
            notificationManager.postAuthorizationNotification(requestId, rappRequestText(context.resources, req))
        }
    }

    fun askDocumentSign(
        requestId: String,
        requester: String,
        documentNames: List<String>,
        containedFiles: List<String>,
        onApproved: (Pin2Submission) -> Unit,
        onDenied: () -> Unit,
        onShown: () -> Unit = {},
        wrongPin: RappCardAnswer.WrongPin? = null,
    ) {
        val req =
            RappAuthRequest
                .DocumentSign(
                    requestId = requestId,
                    requester = requester,
                    wrongPin = wrongPin,
                    documentNames = documentNames,
                    containedFiles = containedFiles,
                    onApproved = { pin2 ->
                        notificationManager.dismissNotification()
                        currentRequest = null
                        onApproved(pin2)
                    },
                    onDenied = {
                        notificationManager.dismissNotification()
                        currentRequest = null
                        onDenied()
                    },
                    onShown = onShown,
                ).forDisplay()
        currentRequest = req
        if (!isForeground) {
            notificationManager.postAuthorizationNotification(requestId, rappRequestText(context.resources, req))
        }
    }

    fun showTapPrompt(
        requestId: String,
        requester: String,
        action: RappAuthAction,
        onCancel: () -> Unit,
    ) {
        currentTapPrompt =
            RappCardTapPrompt(
                requestId = requestId,
                requester = RappDisplayText.inert(requester),
                action = action,
                onCancel = {
                    currentTapPrompt = null
                    onCancel()
                },
            )
        if (!isForeground) {
            currentTapPrompt?.let {
                notificationManager.postAuthorizationNotification(requestId, tapPromptText(it), waitsOnCard = true)
            }
        }
    }

    fun showUnlockWait(
        requestId: String,
        requester: String,
        action: RappAuthAction,
    ) {
        val wait = RappUnlockWait(action, requestId, RappDisplayText.inert(requester))
        currentUnlockWait = wait
        // The keyguard can appear before the activity reports that it stopped.
        postUnlockWait(wait)
    }

    private fun postUnlockWait(wait: RappUnlockWait) {
        notificationManager.postAuthorizationNotification(
            wait.requestId,
            unlockWaitText(wait),
            title = context.getString(R.string.remote_unlock_title),
        )
    }

    /** Shows [message] to the holder until dismissed. */
    fun tell(
        @StringRes message: Int,
    ) {
        currentNotice = message
    }

    fun dismissNotice() {
        currentNotice = null
    }

    fun dismissTapPrompt(requestId: String? = null) {
        if (requestId == null || currentTapPrompt?.requestId == requestId) {
            currentTapPrompt = null
            notificationManager.dismissNotification()
        }
    }

    fun dismiss(requestId: String) {
        if (travel?.requestId == requestId) cancelTravel()
        if (currentRequest?.requestId == requestId) {
            currentRequest = null
            notificationManager.dismissNotification()
        }
        if (currentTapPrompt?.requestId == requestId) {
            currentTapPrompt = null
            notificationManager.dismissNotification()
        }
        if (currentUnlockWait?.requestId == requestId) {
            currentUnlockWait = null
            notificationManager.dismissNotification()
        }
    }

    fun cancel(requestId: String) {
        if (travel?.requestId == requestId) cancelTravel()
        if (currentRequest?.requestId == requestId) {
            currentRequest?.onDenied?.invoke()
            currentRequest = null
            notificationManager.dismissNotification()
        }
        if (currentTapPrompt?.requestId == requestId) {
            currentTapPrompt?.onCancel?.invoke()
            currentTapPrompt = null
            notificationManager.dismissNotification()
        }
        if (currentUnlockWait?.requestId == requestId) {
            currentUnlockWait = null
            notificationManager.dismissNotification()
        }
    }

    private fun tapPromptText(prompt: RappCardTapPrompt): String =
        context.getString(R.string.remote_card_needed, prompt.requester)

    private fun unlockWaitText(wait: RappUnlockWait): String =
        when (wait.action) {
            RappAuthAction.BROWSER_AUTH -> context.getString(R.string.remote_authentication_request, wait.requester)
            RappAuthAction.TRAVEL -> context.getString(R.string.travel_request, wait.requester)
            RappAuthAction.DOCUMENT_SIGN -> context.getString(R.string.remote_signature_request, wait.requester)
        }

    fun dismissAll() {
        cancelTravel()
        currentRequest?.onDenied?.invoke()
        currentRequest = null
        currentTapPrompt?.onCancel?.invoke()
        currentTapPrompt = null
        currentUnlockWait = null
        notificationManager.dismissNotification()
    }
}

/**
 * This request as the holder sees it: the requester's name and every
 * document and contained file name made inert for display
 * ([RappDisplayText]). The dialog and the notification both show the
 * request in this form.
 */
internal fun RappAuthRequest.forDisplay(): RappAuthRequest =
    when (this) {
        is RappAuthRequest.BrowserAuth -> {
            copy(requester = RappDisplayText.inert(requester))
        }

        is RappAuthRequest.DocumentSign -> {
            copy(
                requester = RappDisplayText.inert(requester),
                documentNames = documentNames.map(RappDisplayText::inert),
                containedFiles = containedFiles.map(RappDisplayText::inert),
            )
        }
    }

/** What a request asks of the holder, independent of the card reader in use. */
internal fun rappRequestText(
    resources: Resources,
    request: RappAuthRequest,
): String =
    when (request) {
        is RappAuthRequest.BrowserAuth -> {
            resources.getString(R.string.remote_authentication_request, request.requester)
        }

        is RappAuthRequest.DocumentSign -> {
            val count = request.documentNames.size
            if (count > 1) {
                resources.getQuantityString(R.plurals.remote_signature_request_many, count, request.requester, count)
            } else {
                resources.getString(R.string.remote_signature_request, request.requester)
            }
        }
    }
