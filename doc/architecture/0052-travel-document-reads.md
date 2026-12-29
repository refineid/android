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
insertion and otherwise ask for the card on the phone. The page follows
the macOS travel view. The first read checks DG1 against EF.SOD without
probing DG2 or DG7. The page shows two load actions above surname, given names, date of birth, sex, personal
number if available, nationality, issuing country, document type,
document number and expiry. Combine identical nationality and issuer
codes in one row. Load photo requests only DG2, and Load signature
requests only DG7 if present. Each read checks the issuing country,
document type and full number from a fresh verified DG1 before displaying
an image under the existing name. A loaded image offers copy and save.
A foreground passport CAN stays in volatile memory for these follow-up
reads. Backgrounding or clearing the result wipes it.

A paired requester uses RAPP v26.12.29 section 9.4. The phone names the paired
device and lists each selected field before asking for approval. One
approval permits one fresh read. A local page or cached passport never
supplies a remote result. The phone transmits the approved fields only.
The surname and given names are separate. A personal number requires
issuer-specific validation and an unambiguous century. The reader never
passes through a raw optional field or a document-number continuation.

For a standalone scan, the phone keeps the entered CAN in memory for
image requests from the same foreground RAPP session and reader. Each
image request must also select the issuing country, type and full
document number. The phone compares these with the previous verified
DG1 before releasing anything. The CAN becomes reusable only after
the previous response has been delivered. Closing the completed prompt
leaves it available. A new details scan starts a new document.
Local reads and registered card access remain separate.

## Control actions and hazards

| Hazard | Unsafe action | Control and feedback |
| --- | --- | --- |
| Wrong image under a selected name | Reuse the name after another insertion | Compare the SHA-256 authentication leaf fingerprint on the same PACE channel before selecting the travel application. Fail on any read error or mismatch. |
| Reuse across documents or peers | An unrelated request consumes a held CAN or receives a replacement document | Require a fresh approval, one checkout and a matching verified DG1. Clear the entry and pending copy on failure, mismatch, cancellation, reader change, different selection, backgrounding, withdrawal or session end. Never fall back to another CAN after invalidation. |
| Disclosure beyond consent | Read during setup, send extra fields, or reuse an old approval | Explicit invocation only. Pass the approved selection through JNI and release only the requested fields. Recheck the session, insertion, user decision and lock before sending progress and each result frame. |
| Incomplete read looks successful | Estimate progress or publish before checking the chip files | Count retained bytes of EF.SOD, DG1 and the selected image files. Require MRZ checks and matching EF.SOD hashes before any result. This checks consistency only. |
| Disclosure outlives the task | Publish after dismissal, card replacement or loss of activity | Withdraw the request, reject late results and clear the view on pause. A finished NFC result can survive the end of the tap. A USB result ends with its insertion. |
| Withdrawal overtakes a queued result | Queue the full document while the link is stalled | Wait for each stream flush or final BLE indication acknowledgement. Check authorization at each write or fragment. Abort the connection if a sealed sequence number cannot be delivered. |
| A travel tap registers a login identity | Automatic recognition claims the tag during approval or after a read | Reserve the reader during approval and CAN entry. A resting document cannot start login until the next deliberate login or signing action. |
| Image leaves the app silently | Copy or save without selection | Copy grants a read-only URI to one in-memory image for at most a minute. Mark clipboard content sensitive. Save writes only the selected original to Downloads. A recipient can retain intentional exports. |

[Android image decoding](https://developer.android.com/reference/android/graphics/ImageDecoder)
is bounded before raster allocation. JPEG 2000 support varies by device.
An unavailable decoder, malformed image or size violation rejects the
entire result before display, copy, save or transfer. A remote read
sends the original encoded images only after validation on the phone.
