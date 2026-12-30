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
import fi.refineid.android.core.TravelFields
import fi.refineid.android.core.TravelObserver
import fi.refineid.android.core.TravelReadConfirmation
import fi.refineid.android.core.TravelResult
import fi.refineid.android.core.TravelScan
import fi.refineid.android.nfc.NfcIdentityProgress
import fi.refineid.android.nfc.NfcObservation
import fi.refineid.android.nfc.NfcReaderController
import fi.refineid.android.nfc.NfcReaderSnapshot
import fi.refineid.android.rapp.RappCardRoute
import fi.refineid.android.rapp.TravelApproval
import fi.refineid.android.rapp.TravelCanSession
import fi.refineid.android.travelAvailability
import fi.refineid.android.travelCard
import fi.refineid.android.usb.CardPresence
import fi.refineid.android.usb.ReaderConnectionStatus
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

        fun decode(
            bytes: ByteArray,
            portraitPreview: Boolean = false,
        ): TravelImage? {
            val bitmap =
                runCatching {
                    ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
                        val size = info.size
                        require(size.width in 1..MAX_SIDE && size.height in 1..MAX_SIDE)
                        require(size.width * size.height <= MAX_PIXELS)
                        decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                        decoder.isMutableRequired = portraitPreview
                    }
                }.getOrNull() ?: return null
            if (portraitPreview) bitmap.maskPortraitPaper()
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
    var signatureMissing by mutableStateOf(data.signatureAbsent)
        private set

    // Keep each manual picture with its own verified count. A projection never joins separate reads.
    private val additional = mutableListOf<TravelResult>()

    suspend fun shareCard(
        request: TravelApproval,
        route: RappCardRoute,
        onSelected: () -> Unit,
    ): Boolean {
        if (request.shareCard(route, data, onSelected)) return true
        val binding = data.binding() ?: return false
        return additional.any { binding.matches(it) && request.shareCard(route, it, onSelected) }
    }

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
        additional += incoming.data
        return true
    }

    override fun close() {
        additional.forEach { it.close() }
        additional.clear()
        portrait?.bytes?.fill(0)
        signature?.bytes?.fill(0)
        portrait = null
        signature = null
        data.close()
    }

    companion object {
        /** Automatic images are independent. An unsupported image keeps its manual load action. */
        fun foregroundDocument(data: TravelResult): TravelDetails {
            fun optional(
                bytes: ByteArray?,
                portrait: Boolean = false,
            ): TravelImage? {
                if (bytes == null) return null
                val image = TravelImage.decode(bytes, portraitPreview = portrait)
                if (image == null) {
                    bytes.fill(0)
                    data.invalidateCount()
                }
                return image
            }
            return TravelDetails(data, optional(data.portrait, portrait = true), optional(data.signature))
        }

        /** Validate all selected images before releasing even text to either workflow. */
        fun validated(
            data: TravelResult,
            localPreview: Boolean = true,
        ): TravelDetails? {
            val face = data.portrait?.let { TravelImage.decode(it, portraitPreview = localPreview) ?: return null }
            val signature = data.signature?.let { TravelImage.decode(it) ?: return null }
            return TravelDetails(data, face, signature)
        }
    }
}

/** Called on the main thread after bounded image decoding and before display or handoff. */
internal fun TravelReadConfirmation.forDelivery(
    details: TravelDetails?,
    current: () -> Boolean,
): TravelDetails? =
    use {
        if (details != null && current() && it.confirm(details.data)) {
            details
        } else {
            details?.close()
            null
        }
    }

/** The NFC source is fixed while a passport is pending and while its page is open. */
internal fun NfcReaderSnapshot.ownsDocument(
    registration: Long,
    usb: UsbReaderSnapshot,
): Boolean = usb.cardPresence != CardPresence.PRESENT && availableForTap && registrationGeneration == registration

internal val UsbReaderSnapshot.requestsAccess: Boolean
    get() =
        status == ReaderConnectionStatus.ACCESS_NUMBER_REQUIRED || status == ReaderConnectionStatus.WRONG_ACCESS_NUMBER

internal val UsbReaderSnapshot.showsTravelDocument: Boolean
    get() = cardPresence == CardPresence.PRESENT && accessKnown && requestsAccess

internal class TravelView(
    val title: String?,
    val identity: AuthenticationCardIdentity?,
    val usb: Boolean,
    val canRead: Boolean,
    val manualAccess: Boolean,
    val remote: TravelApproval?,
    private val registration: Long?,
    private val revision: Long? = null,
) {
    init {
        require(usb == (registration == null))
    }

    var inserted: (() -> Boolean)? = null
    val authorized: Boolean
        get() = inserted?.invoke() != false && (remote == null || (remote.active && remote.authorized()))

    var needsEntry by mutableStateOf(manualAccess && authorized && (remote == null || !remote.access.available(remote)))
    var requestedPicture by mutableStateOf<DocumentPicture?>(null)
    var access: CanSubmission? = null
    var usesOpenPassport = false
    var loading by mutableStateOf<DocumentPicture?>(null)
    var started by mutableStateOf(false)
    var detected by mutableStateOf(false)
    var percent by mutableStateOf(0)
    var details by mutableStateOf<TravelDetails?>(null)
    var failed by mutableStateOf(false)

    fun sameRegistration(tap: NfcReaderSnapshot) =
        usb || remote?.requiresRegistration == false ||
            (registration == tap.registrationGeneration && (revision == null || revision == tap.travelRevision))

    fun stillAvailable(
        reader: UsbReaderSnapshot,
        tap: NfcReaderSnapshot,
    ): Boolean =
        canRead && authorized && sameRegistration(tap) &&
            travelSourceAvailable(usb, identity, remote == null, reader, tap)

    fun supports(picture: DocumentPicture?): Boolean =
        canRead && !started && (picture == null || (remote == null && details != null)) &&
            (picture != DocumentPicture.SIGNATURE || details?.signatureMissing == false)

    fun opensLocalCard(picture: DocumentPicture?): Boolean =
        !usb && remote == null && identity != null && picture == null

    fun waitForAccess(
        picture: DocumentPicture?,
        typed: Boolean,
        cached: Boolean,
    ): Boolean {
        if (!authorized) return true
        if (!usb || typed || cached) return false
        requireAccess(picture)
        return true
    }

    fun requireAccess(picture: DocumentPicture?) {
        requestedPicture = picture
        needsEntry = true
    }

    fun begin(picture: DocumentPicture?) {
        started = true
        failed = false
        needsEntry = false
        requestedPicture = null
        loading = picture
        detected = false
        percent = 0
    }
}

/** Never let an open page follow its document to another transport. */
private fun travelSourceAvailable(
    viaUsb: Boolean,
    identity: AuthenticationCardIdentity?,
    local: Boolean,
    reader: UsbReaderSnapshot,
    tap: NfcReaderSnapshot,
): Boolean {
    val inserted = reader.cardPresence == CardPresence.PRESENT
    if (viaUsb != inserted) {
        // Only a local selection can use a different registered card beside the USB insertion.
        val separate = !viaUsb && local && identity != null && identity != reader.cardDetails?.authenticationIdentity
        return separate && tap.availableForTap && tap.travelCard == identity
    }
    return travelAvailability(reader, tap, tap.availableForTap).permits(identity)
}

/** Choose a transport without changing registration or signing selection. */
internal fun travelView(
    card: CardIdentityItem?,
    remote: TravelApproval?,
    usb: UsbReaderSnapshot,
    tap: NfcReaderSnapshot,
    usbAccess: Boolean = usb.accessKnown,
): TravelView {
    val local = card.takeIf { remote == null }
    val selected = if (remote != null) remote.identity else local?.details?.authenticationIdentity
    val attached =
        usb.cardPresence == CardPresence.PRESENT &&
            (selected == null || selected == usb.cardDetails?.authenticationIdentity)
    val supported =
        (local == null || selected != null) && travelSourceAvailable(attached, selected, remote == null, usb, tap)
    return TravelView(
        local?.title,
        selected,
        attached,
        supported,
        supported && (if (attached) !usbAccess else selected == null),
        remote,
        if (attached) null else tap.registrationGeneration,
        tap.travelRevision.takeIf { selected != null && !attached },
    )
}

/** The result belongs to this foreground view. Neither card registration nor signing state owns it. */
internal class TravelController(
    private val reader: UsbReaderController,
    private val nfc: NfcReaderController,
    private val usbSnapshot: () -> UsbReaderSnapshot = { reader.snapshot },
    private val tapSnapshot: () -> NfcReaderSnapshot = { nfc.snapshot },
) {
    private val main = Handler(Looper.getMainLooper())
    private var scan: TravelScan? = null
    private var generation = 0

    private var passportInsertion: Int? = null
    private var passportRegistration: Long? = null

    @Volatile
    private var activeRead: ForegroundDocumentRead? = null
    private var activeMeter: NfcIdentityProgress? = null

    private var remoteAccess: TravelCanSession? = null
    private var passportAccess: CanSubmission? = null
    private var sharing: TravelApproval? = null
    private var sharingCard: TravelApproval? = null
    private var cardContinuity: (() -> Boolean)? = null
    var usbDocument by mutableStateOf(false)
        private set
    var passport by mutableStateOf<TravelDetails?>(null)
        private set
    val hasNfcPassport: Boolean get() = passport != null && passportRegistration != null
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
        observation: NfcObservation? = null,
    ) {
        clearPassport()
        identityProgress.prioritize(NfcIdentityProgress.Priority.DOCUMENT, true)
        if (usb) identityProgress.clear()
        // Capture the source before the first tap. A later registration cannot own this read.
        val registration = if (usb) null else tapSnapshot().registrationGeneration
        passportRegistration = registration
        passportAccess = if (usb) null else can.copy()
        var prepared: TravelDetails? = null
        lateinit var read: ForegroundDocumentRead
        read =
            ForegroundDocumentRead(
                entry = can,
                current = {
                    activeRead === read &&
                        (registration == null || tapSnapshot().ownsDocument(registration, usbSnapshot()))
                },
                update = { accepted, total ->
                    // The NFC worker binds its observer to the particular tap that started reading.
                    if (usb) main.post { if (activeRead === read) passportPercent = percent(accepted, total) }
                },
                preparePassport = { prepared = TravelDetails.foregroundDocument(it) },
                complete = { result ->
                    activeRead = null
                    activeMeter = null
                    if (result == null) clearPassport() else showPassport(result, usb, prepared)
                },
            )
        activeMeter = if (usb) reader.contactlessProgress else identityProgress
        activeRead = read
        if (usb) reader.readDocument(read) else nfc.readDocument(read, observation)
    }

    /** Only an explicit foreground NFC passport can supply verified standalone responses. */
    fun showPassport(
        result: TravelResult,
        usb: Boolean,
        prepared: TravelDetails? = null,
    ) {
        passportPercent = null
        val hasImages = result.portrait != null || result.signature != null
        val details = prepared ?: if (hasImages) null else TravelDetails.validated(result)
        if (result.displayName.isNullOrBlank() || details?.data !== result || (usb && hasImages)) {
            details?.close()
            result.close()
            clearPassport()
            passportFailed = true
            return
        }
        passportInsertion = if (usb) reader.authenticationSessionGeneration else null
        if (!usb && passportRegistration == null) passportRegistration = tapSnapshot().registrationGeneration
        passport = details
        openPassport()
    }

    fun openPassport() {
        if (view != null) return
        // A remote read leaves only the access number on this insertion. Read local details anew.
        val document = passport
        if (document == null) {
            if (usbDocument && reader.hasTravelAccess) open(null)
            return
        }
        remoteAccess?.clear()
        val usb = passportInsertion != null
        generation = passportInsertion ?: 0
        val current = TravelView(document.data.displayName, null, usb, true, false, null, passportRegistration)
        if (usb) current.inserted = reader.captureDocumentInsertion()
        if (!current.eligible) return clearPassport()
        reader.travelReserved = true
        if (!usb) nfc.reserveTravel()
        view =
            current.apply {
                details = document
                access = passportAccess?.copy()
            }
    }

    fun forgetDocument() {
        if (passportInsertion != null || usbDocument) reader.forgetTravelAccess()
        clearPassport()
    }

    /** Serve the open document without replacing its screen or touching the NFC reader. */
    suspend fun shareDocument(request: TravelApproval): Boolean {
        if (request.identity != null) return shareCard(request)
        val registration = passportRegistration ?: return false
        val source = passport ?: return false
        if (!tapSnapshot().ownsDocument(registration, usbSnapshot())) return false
        return request.sharePassport(registration, source.data) {
            remoteAccess = null
            sharing?.takeUnless { it === request }?.revoke()
            sharing = request
        }
    }

    private suspend fun shareCard(request: TravelApproval): Boolean {
        val current = view ?: return false
        val details = current.details ?: return false
        if (current.remote != null || current.identity != request.identity || current.started || !current.eligible) {
            return false
        }
        val route =
            if (current.usb) {
                val proof = cardContinuity ?: return false
                if (!proof() || !reader.monitorsRemoval || !reader.hasTravelAccess) return false
                request.access.observeUsb(request, generation, cached = true, monitored = true, current = proof)
                RappCardRoute.Usb(generation, ready = true)
            } else {
                RappCardRoute.Nfc(tapSnapshot().registrationGeneration)
            }
        return details.shareCard(request, route) {
            sharingCard?.takeUnless { it === request }?.revoke()
            sharingCard = request
        }
    }

    fun clearPassport() {
        sharing?.revoke()
        sharing = null
        val current = view
        if (current?.usb != false || current.remote?.requiresRegistration != false) remoteAccess?.clear()
        val old = activeRead
        activeRead = null
        activeMeter?.clear()
        activeMeter = null
        old?.close()
        if (passport != null && view?.details === passport) closePage()
        passportInsertion = null
        passportRegistration = null
        passportAccess?.close()
        passportAccess = null
        passport?.close()
        passport = null
        passportFailed = false
        passportPercent = null
        identityProgress.prioritize(NfcIdentityProgress.Priority.DOCUMENT, false)
        if (old != null) nfc.cancelPendingDocument(old)
    }

    fun canOpen(card: CardIdentityItem): Boolean = travelView(card, null, usbSnapshot(), tapSnapshot()).canRead

    fun open(
        card: CardIdentityItem?,
        remote: TravelApproval? = null,
    ) {
        closePage()
        if (remote == null) remoteAccess?.clear()
        remoteAccess = remote?.access
        val usb = usbSnapshot()
        val tap = tapSnapshot()
        val identity = if (remote != null) remote.identity else card?.details?.authenticationIdentity
        val current = travelView(card, remote, usb, tap, reader.travelAccessFor(identity))
        generation = if (current.usb) reader.authenticationSessionGeneration else 0
        if (current.usb) {
            current.inserted = reader.captureDocumentInsertion()
            if (remote == null && current.identity != null && reader.monitorsRemoval) {
                cardContinuity = reader.travelContinuity()
            }
        }
        if (!current.eligible) {
            remote?.finish(null)
            return
        }
        if (remote != null && !current.usb && useOpenPassport(remote)) {
            current.usesOpenPassport = true
            current.needsEntry = false
        }
        if (remote != null && current.usb) {
            val proof = reader.travelContinuity()
            remote.access.observeUsb(remote, generation, !current.needsEntry, reader.monitorsRemoval, proof)
            if (!current.authorized) return remote.revoke()
        }
        reader.travelReserved = true
        if (!current.usb) nfc.reserveTravel()
        view = current
    }

    private fun useOpenPassport(request: TravelApproval): Boolean {
        val registration = passportRegistration ?: return false
        val local = passport ?: return false
        val access = passportAccess ?: return false
        return request.access.usePassport(request, local.data, access, registration)
    }

    fun readerChanged() {
        identityProgress.prioritize(NfcIdentityProgress.Priority.USB, usbSnapshot().preferUsb(nfcAvailable = true))
        val removed = usbSnapshot().cardPresence != CardPresence.PRESENT
        val holdsAccess = !removed && reader.hasTravelAccess
        usbDocument = holdsAccess && usbSnapshot().showsTravelDocument
        val insertion = passportInsertion
        val registration = passportRegistration
        val tap = tapSnapshot()
        val lostPhoneDocument = registration != null && !tap.ownsDocument(registration, usbSnapshot())
        val expired = removed || (reader.monitorsRemoval && !holdsAccess)
        val lostUsbDocument = insertion != null && (expired || reader.authenticationSessionGeneration != insertion)
        if (lostPhoneDocument || lostUsbDocument) clearPassport()
        val current = view ?: return
        val lostSource = current.usb && (removed || reader.authenticationSessionGeneration != generation)
        if (lostSource || !current.sameRegistration(tap)) {
            current.remote?.withdraw()
            closePage()
        } else if (!current.eligible) {
            closePage()
        }
    }

    private val TravelView.eligible: Boolean
        get() =
            (!usb || reader.authenticationSessionGeneration == generation) &&
                stillAvailable(usbSnapshot(), tapSnapshot())

    suspend fun start(
        current: TravelView,
        can: CanSubmission?,
        picture: DocumentPicture? = null,
    ) {
        if (view !== current || !current.supports(picture)) {
            can?.close()
            return
        }
        val remote = current.remote
        if (!current.eligible) {
            can?.close()
            return closePage()
        }
        if (current.waitForAccess(picture, typed = can != null, cached = reader.travelAccessFor(current.identity))) {
            can?.close()
            if (!current.eligible || remote?.images?.continuousAccess == true) closePage()
            return
        }
        current.begin(picture)
        if (remote == null && !current.usb && can != null) {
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
            if (!current.eligible) return closePage()
            if (current.usb && remote?.reuseImage { current.percent = TravelObserver.FULL_PERCENT } == true) return
            if (!current.usb && remote != null) {
                if (!remote.waiting(true)) return closePage()
                if (current.manualAccess) entry = remote.access.checkout(remote, can) ?: return closePage()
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
        val localCard = current.opensLocalCard(picture)
        return TravelScan(
            current.identity,
            remote?.fields ?: picture?.fields() ?: TravelFields(TravelFields.DETAILS),
            can ?: current.access?.copy(),
            onDetected = {
                if (!current.usb && remote != null && !remote.waiting(false)) remote.revoke()
                main.post { if (view === current) current.detected = true }
            },
            isAuthorized = { current.stillAvailable(usbSnapshot(), tapSnapshot()) },
            onInvalid = { remote?.validationFailed() },
            onProgress = { accepted, total ->
                main.post {
                    if (view === current) current.percent = percent(accepted, total)
                }
                remote?.progress(accepted, total) ?: true
            },
            localCardDetails = localCard,
            onResult = { result, confirmation -> deliver(current, result, confirmation, localCard) },
        )
    }

    private fun deliver(
        current: TravelView,
        result: TravelResult?,
        confirmation: TravelReadConfirmation,
        localCard: Boolean,
    ) {
        val remote = current.remote
        val decoded =
            result?.let {
                if (localCard) {
                    TravelDetails.foregroundDocument(it)
                } else {
                    TravelDetails.validated(it, localPreview = remote == null)
                }
            }
        if (decoded == null && result != null) {
            result.close()
            remote?.validationFailed()
        }
        main.post {
            // The USB removal interrupt retires the checkout before the UI sees the new snapshot.
            val details =
                confirmation.forDelivery(decoded) {
                    view === current && current.eligible
                }
            when {
                view !== current -> {
                    details?.close()
                    return@post
                }

                !current.eligible -> {
                    details?.close()
                    closePage()
                }

                remote != null -> {
                    val borrowed = current.usesOpenPassport && remote.active
                    if (!remote.finish(details?.data) && borrowed) clearPassport()
                }

                else -> {
                    val picture = current.loading
                    current.started = false
                    current.loading = null
                    when {
                        details == null -> {
                            current.failed = true
                            if (current.usb && !reader.travelAccessFor(current.identity)) current.requireAccess(picture)
                        }

                        picture == null -> {
                            current.details = details
                        }

                        current.details?.accept(picture, details) != true -> {
                            details.close()
                            current.failed = true
                        }
                    }
                    if (!current.usb && current.failed && passport != null && current.details === passport) {
                        clearPassport()
                        passportFailed = true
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
        sharingCard?.revoke()
        sharingCard = null
        cardContinuity = null
        reader.travelReserved = false
        scan?.close()
        scan = null
        if (!old.usb && old.canRead) nfc.travel(null)
        old.access?.close()
        if (old.details !== passport) old.details?.close()
        old.remote?.revoke()
    }
}

private fun UsbReaderController.travelAccessFor(identity: AuthenticationCardIdentity?): Boolean =
    if (identity == null) hasStandaloneTravelAccess else hasTravelAccess

private fun percent(
    accepted: Int,
    total: Int,
): Int = (accepted.toLong() * TravelObserver.FULL_PERCENT / total).toInt()
