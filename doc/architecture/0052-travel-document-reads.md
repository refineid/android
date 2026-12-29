# 0052. Travel document reads

## Scope

**Read identity card** opens the same CAN entry for a personal card and
a passport. The reader identifies the document. For a passport, show
the surname followed by all given names in the identity row. Keep the
passport in memory only while the activity is in front. After an NFC
read the holder can lift the passport and inspect the result. Clearing
the identity row or leaving the app discards it. A USB result is also
cleared when the passport leaves the reader. These actions preserve any
registered identity card.
A passport provides no sign-in, PIN management or signing actions.

Tap the name to open the travel page. A passport already read needs no
further tap to display its text. For an eligible registered card, prefer the matching USB
insertion and otherwise ask for the card on the phone.

Two local actions can load images automatically when Android reports
extended APDU support on the built-in NFC reader for that tap.

- Reading a passport after a missing eID application requires a verified
  Finnish-issued TD3 passport.
- Opening a registered personal card's travel details requires a live
  authentication certificate matching the selected card's SHA-256 leaf
  fingerprint and a verified Finnish-issued TD1 identity card. Login
  and registration never request travel images.

Each action uses one CAN PACE channel. Core checks DG1 against EF.SOD
and verifies the document type and issuer before reading the listed DG2
and DG7 files with protected reads of up to 4096 bytes. Each file must
match its original EF.SOD hash and pass image validation. The app decodes
images on the NFC worker and checks the read is still current before
display. The channel ends with the read. USB, short-only readers and
other issuers keep the basic text-only first read. A paired read always
uses the requested fields.

One progress meter covers the read. The app retains the final byte count
for an NFC passport only when the last accepted count reached the total
and matches the sum of the verified files. A failed image decode invalidates
that count. The original EF.SOD inventory distinguishes an absent DG7
from an unread or invalid signature.

Center the photo above the signature and the name. In the local preview,
fade the connected neutral backdrop. Matching light grey upper margins
can identify paper behind a scan border. Preserve
enclosed highlights and the original bytes for copy, save and delivery.
Offer a retry for an unread or undecodable listed image. Omit the
signature and its action entirely when the inventory lacks DG7.
Draw the signature in the theme's text color
on transparent paper over a short baseline. Only the local heading puts all
given names before the surname and title-cases the words. Keep the
verified MRZ spelling without guessing missing accents. Below the name,
show date of birth, personal number if available, nationality, issuing
country, document number and expiry. Sex and document type remain
available in the verified data and appear in a paired request's field
list only when requested. Combine identical nationality and issuer
codes in one row. The Finnish view omits this row when both codes are FIN.
Label the number by document kind. In Finnish, use `Korttinumero` for TD1
and `Passi` for TD3. Keep the generic label when the kind is unknown.

Load photo requests only DG2, and Load signature
requests only DG7 if present. Each manual read checks the issuing country,
document type and full number from a fresh verified DG1 before displaying
an image under the existing name. Copy and save use the original bytes.
An explicit save to Downloads uses the uppercase surname and given
names from DG1 followed by ` - Portrait` or ` - Signature` and the
original image extension. Show a short system toast once the file is visible in Downloads.
Keep the page layout unchanged.
The clipboard URI remains opaque.
For built-in NFC, the CAN stays in volatile memory with the open
passport. Clearing the result, changing registration, switching to a
USB card or leaving the app wipes that copy.

For a USB contact slot or contactless pad with a removal interrupt,
the reader owns a volatile CAN for one uninterrupted insertion. A successful card open or verified
travel read makes it available for subsequent local and paired reads,
including new connections and a different paired requester. Closing a
page or ending a connection clears the result and approval. The reader
can retain access only while it can establish that the same card remains
present. Removal, unplugging, switching readers, explicit forget, rejected
access or a conflicting verified document binding invalidates the entry
and any checkout. A remote scan can leave a travel row on the phone.
Opening it performs a new local read. The reader never registers a
travel CAN for login, writes it to storage or sends it to a requester.
Commit a new travel CAN only after image validation and a final check
of the original insertion, the view and the approval.

A reader that only polls can miss a swap between polls. If the interrupt
listener cannot start or fails, retire the pending checkouts, wipe the CAN
and switch to polling. Each travel read there requires fresh CAN entry, including each requested picture.
Already verified passport text stays available on the open local page
until removal is observed or the holder clears it or leaves the app.
Each picture still requires a matching document on a fresh read.

## Reader and identity selection

Every encrypted `card.status` carries both travel flags under
[RAPP v26.12.29 sections 8.4 and 9.4](https://github.com/refineid/core/blob/main/Documentation/protocols/rapp-v26.12.29.md).
A standalone request needs `travel`. An identity request needs
`card_travel` and the exact reported authentication fingerprint. The
requester keeps these facts with the live session. Neither flag creates
a login or signing offer. A failed bound request never starts a
standalone scan.

An inserted USB document takes precedence for paired reads. A ready
citizen card can serve both requests. For the bound form, match the
opening preflight and the reader's authentication identity to the
certificate in this report. A citizen card awaiting activation, a
passport waiting for its CAN or a CAN-opened document awaiting activation
can serve a standalone read. Unknown profiles offer no bound read.
An organizational or Estonian card in the USB reader offers neither.

With no USB insertion, the enabled NFC scanner can read a separate
passport even with a registered organizational card. The phone records
citizen profile evidence from the native opening preflight alongside the
registered authentication certificate. Replacement or removal clears
this evidence. A registration without it needs a successful card open
before offering a bound read. Require local access, the same registration,
matching reader and reported fingerprints, and no organizational card
identified on the antenna. Never infer the profile from certificate
country or NFC support. A profile change retires the previous travel
evidence even when the certificate stays the same.

An independent remote NFC scan can continue across a change to the
login registration while the same scanner remains available. A request
using a borrowed or retained document entry still requires the original
registration. A fresh entry cannot carry over to another registration.
A USB insertion or a scanner interruption ends the scan.

A change to either flag sends a new report. Withdrawal of the required
capability ends the selection immediately, including while waiting for
unlock. A later report cannot revive it. The bridge sends the status
before the rejection. A change to the other flag alone leaves the
request and any image permission intact.

## Consent and delivery

A paired requester uses RAPP v26.12.29 section 9.4. For a new scan the phone
names the paired device and lists each selected field before asking for approval.
When the holder must enter a CAN, the last digit in the empty, request-specific
field approves the displayed request and starts the read. Back, an edge
swipe or a tap outside the dialog cancels entry. If the phone already has
access, require one sharing action unless the image is covered below.
Local and paired travel views hide progress during CAN entry and while
waiting for approval. The meter starts at 0% when the read starts,
including the wait for an NFC tap.

Opening a passport with a CAN authorizes standalone requests from paired
devices while the unlocked app holds that passport in the foreground.
Lifting it after reading is fine. Use the existing verified file set in
RAM, leave the current page in place and send only the requested fields.
Use the original final byte count once. Each delivery owns a new copy of
the requested encoded images. A disconnect ends that delivery. A new
connection must qualify independently. Forgetting the passport, changing
registration, switching to a USB card, locking or leaving the app ends
the permission and clears the local copy. A fingerprint-bound request
can never use this path. A failed image check prevents reuse.

At admission, require the live report and the matching reader capability
before waiting for the reader or an unlock. A later report cannot make an
ineligible request valid. Drain the initial USB insertion
interrupt before reading card health or identity. A later slot change,
including one during preflight, retires the insertion and starts a
fresh probe. Updating CAN availability alone preserves the insertion.
Recheck the same insertion and any requested authentication fingerprint
against both the current status and the selected reader before showing
consent and throughout delivery. A standalone request never borrows a
local identity or its name.

For full text details alone (4092), return `signature_available` from
the same EF.SOD inventory that checked DG1. This also applies when serving
the open passport from RAM. Core validates this boolean and forbids it
for every other selection. Its value grants no access to the image and
does not require a separate probe. The requester hides the signature
action when the flag is false.

The surname and given names are separate. A personal number requires
issuer-specific validation and an unambiguous century. The reader never
passes through a raw optional field or a document-number continuation.

On a USB reader with removal monitoring, approval of all ten text fields
(4092) explicitly includes the photo and signature on demand. The phone
reads only text. Permission takes effect after the transport finishes
sending a verified successful result. A queued or expired response grants
nothing. A later request for just one image and the three document
identifiers (1793 or 1794) shows the requesting device, fields, progress
and Cancel without a second approval tap. The first request for each
image reads it from the chip and checks a fresh verified DG1 against
the original issuer, document type and full number.

After the final successful send, the phone keeps that image's original
encoded bytes and completed chip byte count in RAM under this permission.
Keep the portrait and signature separately. An absent signature leaves
no entry. For an identical covered request, check the permission,
insertion and binding again. Report the original equal counts once,
then send a fresh response for this operation without reading the chip.
Discard each operation's result, frames and delivery state. A local
view can neither supply nor use these images.

This permission requires the same authenticated session, paired device,
optional certificate fingerprint and continuously monitored insertion
through the last send. A new decision replaces it. Wipe both images
whenever permission ends, including on loss of removal monitoring.
Loss of continuity, removal, forgetting the document, lock, backgrounding, cancellation,
failure, withdrawal or disconnect revokes outstanding use and discards
unfinished results. Screen-off and unlock events retire the permission
even if the activity stays visible between session checks. Each USB
request keeps the original insertion through delivery, including reads
with their own approval. A new built-in NFC scan or polling reader read
requires a separate decision for each request.

For a standalone scan that needs a fresh NFC read, a request can borrow the
open local passport's CAN after approval. No copy survives the approved
operation outside the local passport. Otherwise, a CAN entered for the
request can serve repeated details and image requests on the same
foreground RAPP session and reader after delivery of the previous
response. Both cases require the issuing country, type and full document
number in the approved selection. Compare them with the fresh verified
DG1 before releasing anything. NFC registration remains separate.

## Control actions and hazards

| Hazard | Unsafe action | Control and feedback |
| --- | --- | --- |
| Wrong document offered for disclosure | Treat scanner availability as evidence for a login identity | Require the selected profile, reader and fingerprint for bound reads. Keep standalone scans separate and omit a login name. |
| Stale approval after a brief withdrawal | The selected capability returns before a worker or cached image is used | Track each capability independently. Retire queued work and erase both images on loss of the required capability. Abort a blocked delivery. |
| Wrong image under a selected name | Reuse the name after another insertion | Compare the SHA-256 authentication leaf fingerprint on the same PACE channel before selecting the travel application. Fail on a certificate read error or mismatch. Require the verified Finnish document type and issuer before automatic image reads. |
| Reuse across documents | An unrelated request receives a replacement document | Bind USB access to the live insertion. Use the same open NFC passport and registration for each projected response. A fresh NFC read reusing a CAN requires all three identifiers. Reject stale checkouts without fallback. |
| Entry approves the wrong request | A partial entry survives replacement or dismissal | Start with a new empty field per request, clear on disposal and accept completion once for the current foreground request only. |
| Reuse of consent | A different requester receives a previous image | Allow reuse only for the identical covered selection on the approved connection, document and monitored insertion. Erase both images when that permission ends. Wipe each request's copy after delivery or interruption. |
| Disclosure beyond consent | Read during setup, send extra fields, or reuse an old approval | Explicit invocation only. Pass the approved selection through JNI and release only the requested fields. Recheck the session, insertion, user decision and lock before sending progress and each result frame. |
| Incomplete read looks successful | Estimate progress or publish before checking the chip files | Count retained bytes of EF.SOD, DG1 and the selected image files. Require MRZ checks and matching EF.SOD hashes before any result. Reuse only the final count from the verified read. This checks consistency only. |
| Disclosure outlives the task | Publish after dismissal, card replacement or loss of activity | Revoke the active delivery, reject late results and clear the view on pause. A finished NFC result can survive the end of the tap. A USB result ends with its insertion. |
| Withdrawal overtakes a queued result | Queue the full document while the link is stalled | Wait for each stream flush or final BLE indication acknowledgement. Check authorization at each write or fragment. Abort the connection if a sealed sequence number cannot be delivered. |
| A travel tap registers a login identity | Automatic recognition claims the tag during approval or after a read | Reserve the reader during approval and CAN entry. A resting document cannot start login until the next deliberate login or signing action. |
| Image leaves the app silently | Copy or save without selection | Copy grants a read-only URI to one in-memory image for at most a minute. Mark clipboard content sensitive. Save writes only the selected original to Downloads. A recipient can retain intentional exports. |

[Android image decoding](https://developer.android.com/reference/android/graphics/ImageDecoder)
is bounded before raster allocation. JPEG 2000 support varies by device.
An unavailable decoder, malformed image or size violation rejects a
manual or remote read before display, copy, save or transfer. An
automatic read omits only the affected image and keeps the verified
text and any independently verified image. A remote read sends the
original encoded images only after validation on the phone.
