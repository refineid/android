// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

package fi.refineid.android.ui

import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import fi.refineid.android.core.AuthenticationCardIdentity
import fi.refineid.android.core.CanSubmission
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.core.TravelResult
import fi.refineid.android.core.TravelScan
import fi.refineid.android.nfc.NfcReaderController
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.UsbReaderController
import fi.refineid.android.usb.UsbReaderSnapshot
import java.nio.ByteBuffer

internal class TravelImage private constructor(
    val bytes: ByteArray,
    val bitmap: Bitmap,
    val extension: String,
    val mime: String,
) {
    companion object {
        private const val MAX_SIDE = 4096
        private const val MAX_PIXELS = 2_000_000
        private const val MARKER_PREFIX: Byte = -1
        private const val JPEG_START: Byte = -40

        fun decode(bytes: ByteArray): TravelImage? {
            val bitmap =
                runCatching {
                    ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
                        val size = info.size
                        require(size.width in 1..MAX_SIDE && size.height in 1..MAX_SIDE)
                        require(size.width * size.height <= MAX_PIXELS)
                        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                    }
                }.getOrNull() ?: return null
            // The native reader returns JPEG, JP2 or a raw JPEG 2000 codestream.
            return when {
                bytes.firstOrNull() != MARKER_PREFIX -> TravelImage(bytes, bitmap, "jp2", "image/jp2")
                bytes.getOrNull(1) != JPEG_START -> TravelImage(bytes, bitmap, "j2k", "image/j2c")
                else -> TravelImage(bytes, bitmap, "jpg", "image/jpeg")
            }
        }
    }
}

internal class TravelDetails private constructor(
    val data: TravelResult,
    val portrait: TravelImage?,
    val signature: TravelImage?,
) {
    companion object {
        /** Validate all selected images before releasing even text to either workflow. */
        fun validated(data: TravelResult): TravelDetails? {
            val face = data.portrait?.let { TravelImage.decode(it) ?: return null }
            val signature = data.signature?.let { TravelImage.decode(it) ?: return null }
            return TravelDetails(data, face, signature)
        }
    }
}

internal class TravelView(
    val title: String?,
    val identity: AuthenticationCardIdentity?,
    val usb: Boolean,
    val canRead: Boolean,
    val needsEntry: Boolean,
    val remote: TravelApproval?,
) {
    var started by mutableStateOf(false)
    var detected by mutableStateOf(false)
    var percent by mutableStateOf<Int?>(null)
    var details by mutableStateOf<TravelDetails?>(null)
    var failed by mutableStateOf(false)
}

/** Choose a transport without changing registration or signing selection. */
internal fun travelView(
    card: CardIdentityItem?,
    remote: TravelApproval?,
    usb: UsbReaderSnapshot,
    tap: NfcReaderSnapshot,
): TravelView {
    val selected = remote?.identity ?: card?.details?.authenticationIdentity
    val attached =
        usb.cardPresence == CardPresence.PRESENT &&
            (selected == null || selected == usb.cardDetails?.authenticationIdentity)
    val primed = selected != null && selected == tap.cardDetails?.authenticationIdentity && tap.canTravel
    val supported =
        when {
            card == null && selected == null -> true
            selected == null -> false
            attached -> usb.citizen
            else -> primed && tap.cardKind != NfcCardKind.ORGANIZATION
        }
    return TravelView(
        card?.title,
        selected,
        attached,
        supported && (attached || tap.availableForTap),
        if (attached) !usb.accessKnown else !primed,
        remote,
    )
}

/** The result belongs to this foreground view. Neither card registration nor signing state owns it. */
internal class TravelController(
    private val reader: UsbReaderController,
    private val nfc: NfcReaderController,
) {
    private val main = Handler(Looper.getMainLooper())
    private var scan: TravelScan? = null
    private var generation = 0

    var view by mutableStateOf<TravelView?>(null)
        private set

    fun open(
        card: CardIdentityItem?,
        remote: TravelApproval? = null,
    ) {
        dismiss()
        val usb = reader.snapshot
        val tap = nfc.snapshot
        val current = travelView(card, remote, usb, tap)
        generation = if (current.usb) reader.authenticationSessionGeneration else 0
        reader.travelReserved = true
        if (!current.usb && current.canRead) nfc.reserveTravel()
        view = current
    }

    fun readerChanged() {
        val removed = reader.snapshot.cardPresence != CardPresence.PRESENT
        if (view?.usb == true && (removed || reader.authenticationSessionGeneration != generation)) {
            view?.remote?.withdraw()
            dismiss()
        }
    }

    suspend fun start(
        current: TravelView,
        can: CanSubmission?,
    ) {
        if (view !== current || current.started || !current.canRead) {
            can?.close()
            return
        }
        current.started = true
        val remote = current.remote
        try {
            if (remote != null && !remote.approve()) return dismiss()
            if (view !== current) return
            if (!current.usb && remote != null && !remote.waiting(true)) return dismiss()
            val mask = if (current.identity == null) TravelFields.ALL else TravelFields.IMAGES
            val task =
                TravelScan(
                    current.identity,
                    remote?.fields ?: TravelFields(mask),
                    can,
                    onDetected = {
                        if (!current.usb && remote != null && !remote.waiting(false)) remote.revoke()
                        main.post { if (view === current) current.detected = true }
                    },
                    isAuthorized = { remote?.authorized?.invoke() ?: true },
                    onInvalid = { remote?.validationFailed() },
                    onProgress = { accepted, total ->
                        main.post {
                            if (view === current) current.percent = accepted * TravelObserver.FULL_PERCENT / total
                        }
                        remote?.progress?.invoke(accepted, total) ?: true
                    },
                    onResult = { result -> deliver(current, result) },
                )
            scan = task
            if (current.usb) reader.travel(task) else nfc.travel(task)
        } finally {
            if (view !== current || scan == null) can?.close()
        }
    }

    private fun deliver(
        current: TravelView,
        result: TravelResult?,
    ) {
        val remote = current.remote
        val details = result?.let(TravelDetails::validated)
        if (details == null && result != null) {
            result.close()
            remote?.validationFailed()
        }
        main.post {
            when {
                view !== current -> result?.close()
                remote != null -> remote.finish(details?.data)
                details == null -> current.failed = true
                else -> current.details = details
            }
        }
    }

    fun dismiss() {
        val old = view ?: return
        view = null
        reader.travelReserved = false
        scan?.close()
        scan = null
        if (!old.usb && old.canRead) nfc.travel(null)
        old.details?.data?.close()
        old.remote?.revoke()
    }
}
