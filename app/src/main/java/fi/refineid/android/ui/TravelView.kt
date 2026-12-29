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
import fi.refineid.android.core.ForegroundDocumentRead
import fi.refineid.android.core.NfcCardKind
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.core.TravelResult
import fi.refineid.android.core.TravelScan
import fi.refineid.android.nfc.NfcIdentityProgress
import fi.refineid.android.nfc.NfcReaderController
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.rapp.TravelCanSession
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

internal enum class DocumentPicture(
    val selection: Int,
) {
    PORTRAIT(TravelFields.PORTRAIT),
    SIGNATURE(TravelFields.SIGNATURE),
    ;

    fun fields() = TravelFields(TravelFields.BINDING or selection)
}

internal class TravelDetails private constructor(
    val data: TravelResult,
    portrait: TravelImage?,
    signature: TravelImage?,
) : AutoCloseable {
    var portrait by mutableStateOf(portrait)
        private set
    var signature by mutableStateOf(signature)
        private set
    var signatureMissing by mutableStateOf(false)
        private set

    /** Adopt the selected image only after the new, hash-checked DG1 matches. */
    fun accept(
        picture: DocumentPicture,
        incoming: TravelDetails,
    ): Boolean {
        if (data.binding()?.matches(incoming.data) != true) return false
        when (picture) {
            DocumentPicture.PORTRAIT -> {
                if (portrait != null || incoming.signature != null) return false
                portrait = incoming.portrait ?: return false
            }

            DocumentPicture.SIGNATURE -> {
                if (signature != null || incoming.portrait != null) return false
                signature = incoming.signature
                signatureMissing = signature == null
            }
        }
        return true
    }

    override fun close() {
        portrait?.bytes?.fill(0)
        signature?.bytes?.fill(0)
        portrait = null
        signature = null
        data.close()
    }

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
    val manualAccess: Boolean,
    val remote: TravelApproval?,
) {
    val needsEntry = manualAccess && (remote == null || !remote.access.available(remote))
    var access: CanSubmission? = null
    var loading by mutableStateOf<DocumentPicture?>(null)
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

    private var passportInsertion: Int? = null

    @Volatile
    private var activeRead: ForegroundDocumentRead? = null

    private var remoteAccess: TravelCanSession? = null
    private var passportAccess: CanSubmission? = null
    var passport by mutableStateOf<TravelDetails?>(null)
        private set
    val identityProgress = nfc.identityProgress
    var passportPercent by mutableStateOf<Int?>(null)
        private set
    var passportFailed by mutableStateOf(false)
        private set
    var view by mutableStateOf<TravelView?>(null)
        private set

    fun readIdentity(
        can: CanSubmission,
        usb: Boolean,
    ) {
        clearPassport()
        identityProgress.prioritize(NfcIdentityProgress.Priority.DOCUMENT, true)
        if (usb) identityProgress.clear()
        // This foreground copy is never registered and is discarded on leaving the app.
        passportAccess = can.copy()
        lateinit var read: ForegroundDocumentRead
        read =
            ForegroundDocumentRead(
                entry = can,
                current = { activeRead === read },
                update = { accepted, total ->
                    // The NFC worker binds its observer to the particular tap that started reading.
                    if (usb) main.post { if (activeRead === read) passportProgress(accepted, total) }
                },
                complete = { result ->
                    activeRead = null
                    if (result == null) clearPassport() else showPassport(result, usb)
                },
            )
        activeRead = read
        if (usb) reader.readDocument(read) else nfc.readDocument(read)
    }

    /** A local document is display-only, tied to this foreground activity and reader insertion. */
    fun showPassport(
        result: TravelResult,
        usb: Boolean,
    ) {
        clearPassportProgress()
        if (result.displayName.isNullOrBlank() || result.portrait != null || result.signature != null) {
            result.close()
            clearPassport()
            passportFailed = true
            return
        }
        passportInsertion = if (usb) reader.authenticationSessionGeneration else null
        passport = TravelDetails.validated(result)
    }

    fun passportProgress(
        accepted: Int,
        total: Int,
    ) {
        passportPercent = percent(accepted, total)
    }

    fun clearPassportProgress() {
        passportPercent = null
    }

    fun openPassport() {
        val document = passport ?: return
        if (view != null) return
        remoteAccess?.clear()
        val usb = passportInsertion != null
        generation = passportInsertion ?: 0
        reader.travelReserved = true
        if (!usb) nfc.reserveTravel()
        view =
            TravelView(document.data.displayName, null, usb, true, false, null).apply {
                details = document
                access = passportAccess?.copy()
            }
    }

    fun clearPassport() {
        remoteAccess?.clear()
        val old = activeRead
        if (old != null) identityProgress.clear()
        activeRead = null
        old?.close()
        if (passport != null && view?.details === passport) closePage()
        passportInsertion = null
        passportAccess?.close()
        passportAccess = null
        passport?.close()
        passport = null
        passportFailed = false
        clearPassportProgress()
        identityProgress.prioritize(NfcIdentityProgress.Priority.DOCUMENT, false)
    }

    fun canOpen(card: CardIdentityItem): Boolean = travelView(card, null, reader.snapshot, nfc.snapshot).canRead

    fun open(
        card: CardIdentityItem?,
        remote: TravelApproval? = null,
    ) {
        closePage()
        if (remote == null) remoteAccess?.clear()
        remoteAccess = remote?.access
        val usb = reader.snapshot
        val tap = nfc.snapshot
        val current = travelView(card, remote, usb, tap)
        generation = if (current.usb) reader.authenticationSessionGeneration else 0
        reader.travelReserved = true
        if (!current.usb && current.canRead) nfc.reserveTravel()
        view = current
    }

    fun readerChanged() {
        identityProgress.prioritize(NfcIdentityProgress.Priority.USB, reader.snapshot.preferUsb(nfcAvailable = true))
        val removed = reader.snapshot.cardPresence != CardPresence.PRESENT
        val insertion = passportInsertion
        if (insertion != null && (removed || reader.authenticationSessionGeneration != insertion)) {
            clearPassport()
        }
        if (view?.usb == true && (removed || reader.authenticationSessionGeneration != generation)) {
            view?.remote?.withdraw()
            closePage()
        }
    }

    suspend fun start(
        current: TravelView,
        can: CanSubmission?,
        picture: DocumentPicture? = null,
    ) {
        if (view !== current || current.started || !current.canRead) {
            can?.close()
            return
        }
        val remote = current.remote
        if (picture != null && (remote != null || current.details == null)) {
            can?.close()
            return
        }
        current.started = true
        current.failed = false
        current.loading = picture
        current.detected = false
        current.percent = null
        if (remote == null && can != null) {
            current.access?.close()
            current.access = can.copy()
        }
        var entry = can
        try {
            if (remote != null && !remote.approve()) {
                if (view === current) closePage()
                return
            }
            if (view !== current) return
            if (!current.usb && remote != null && !remote.waiting(true)) return closePage()
            if (remote != null && current.manualAccess) {
                entry = remote.access.checkout(remote, can) ?: return closePage()
            }
            val task = createScan(current, entry, picture)
            scan = task
            if (current.usb) reader.travel(task) else nfc.travel(task)
        } finally {
            if (view !== current || scan == null) entry?.close()
        }
    }

    private fun createScan(
        current: TravelView,
        can: CanSubmission?,
        picture: DocumentPicture?,
    ): TravelScan {
        val remote = current.remote
        return TravelScan(
            current.identity,
            remote?.fields ?: picture?.fields() ?: TravelFields(TravelFields.DETAILS),
            can ?: current.access?.copy(),
            onDetected = {
                if (!current.usb && remote != null && !remote.waiting(false)) remote.revoke()
                main.post { if (view === current) current.detected = true }
            },
            isAuthorized = { remote?.authorized?.invoke() ?: true },
            onInvalid = { remote?.validationFailed() },
            onProgress = { accepted, total ->
                main.post {
                    if (view === current) current.percent = percent(accepted, total)
                }
                remote?.progress?.invoke(accepted, total) ?: true
            },
            onResult = { result -> deliver(current, result) },
        )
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
                view !== current -> {
                    result?.close()
                }

                remote != null -> {
                    remote.finish(details?.data)
                }

                else -> {
                    val picture = current.loading
                    current.started = false
                    current.loading = null
                    when {
                        details == null -> {
                            current.failed = true
                        }

                        picture == null -> {
                            current.details = details
                        }

                        current.details?.accept(picture, details) != true -> {
                            details.close()
                            current.failed = true
                        }
                    }
                }
            }
        }
    }

    fun dismiss() {
        identityProgress.clear()
        closePage()
        clearPassport()
    }

    fun closePage() {
        val old = view ?: return
        view = null
        reader.travelReserved = false
        scan?.close()
        scan = null
        if (!old.usb && old.canRead) nfc.travel(null)
        old.access?.close()
        if (old.details !== passport) old.details?.close()
        old.remote?.revoke()
    }
}

private fun percent(
    accepted: Int,
    total: Int,
): Int = (accepted.toLong() * TravelObserver.FULL_PERCENT / total).toInt()
