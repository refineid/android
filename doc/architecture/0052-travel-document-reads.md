# 0052. Travel document reads

## Scope

The holder opens a name on the home screen or chooses a standalone
travel read. An attached card with the selected authentication leaf
takes priority. A standalone scan accepts a CAN-capable passport or
an unactivated document without requiring a login identity. Supplying
the CAN for this scan does not register a new login card.

A paired requester uses RAPP v26.12.28 section 9.4. The phone displays
the paired device name and requested fields. A separate approval releases
one scan. The same Android UI drives USB and NFC for both kinds of read.

## Control actions and hazards

| Hazard | Unsafe action | Control and feedback |
| --- | --- | --- |
| Wrong image under a selected name | Reuse the name after another insertion | Compare the SHA-256 authentication leaf fingerprint on the same PACE channel before selecting the travel application. Fail on any read error or mismatch. |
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
