# ADR 0034: Contactless session boundary

Status: Accepted

Date: 2026-08-17

## Context

[Public discovery](0033-nfc-transport-border.md) can read EF.CardAccess
before opening a channel. Finnish personal cards use CAN-PACE.
[Organization cards](0047-organization-card-contactless.md) use the
credential for the requested operation. Core supplies PACE, secure
messaging and PKCS#15. Kotlin owns the Android tag, reader choice and
operation lifetime. The native bridge provides one-shot operations and
a held channel for an uninterrupted session.

## Decision

The one-shot path opens PACE, wraps its transport and drops the session
at the end of the operation. A held channel belongs to one physical
transport owner. A new open first clears that owner's previous session.
Closing or losing the channel invalidates the observation with it.

On contactless registration, the authentication certificate reader selects
PKCS#15 itself. The opener can omit a preceding selection. The
[activation decision](0044-card-activation-at-first-tap.md) reuses the
PIN 1 status that resolved the profile. Issuer discovery still restores
PKCS#15 after visiting other directories.

After a confirmed open, the held session can supply the authentication
leaf to the immediately following credential health check. That check
needs the certificate's validity start and can skip downloading the leaf
again. Returning the session drops the observation. A new channel or a
different owner cannot use it. Each signing operation still performs its
own preflight and reads the required evidence.

### Initial NFC read and progress

Local and paired prompts hide the bar and percentage during CAN or
PIN 1 entry, including retries. Filling the field leaves the meter
hidden. When the read starts, replace the fields and submit action
with progress. Start at 0% when waiting for the requested tap,
opening an organization card or checking a card in the USB reader.
If the reader already reported progress, show that value immediately.

The identity row starts at 0% on an actual tap. PACE has no file size.
The meter uses the bytes the reader has kept, never the number of
seconds elapsed or the size of encrypted traffic. A validated result
completes the meter. Cancellation, replacement and failure clear it.

| Read | Counted bytes | Other work |
|---|---|---|
| Personal card with an EF.4331 leaf | One authentication certificate, including its DER header and excluding padding | Activation, issuer discovery and signing eligibility can still run after the transfer. The counter stays below 100% until the open succeeds. |
| Basic passport | Encoded DG1 and EF.SOD, including each header once | Check the inventory, hashes and MRZ before display. |
| Finnish TD3 passport or local Finnish TD1 card details on extended-capable built-in NFC | DG1, EF.SOD and the available DG2 and DG7 files, including each header once | After DG1 verification, probe the optional file lengths to set one total. Only independently checked images appear. |
| Discovered certificate with an indirect PKCS#15 path | No fixed total is reported by that reader | Show the start and completion without making up intermediate values. |

Core probes the mandatory DG1 and EF.SOD headers before reading the rest
of EF.SOD. The next DG1 command resumes by short file identifier at the
first unread byte. This uses the same number of reads as probing DG1
after EF.SOD. ISO/IEC 7816-4 section 11.2.3 defines this addressing.
The [foreground travel read](0052-travel-document-reads.md) uses one
meter for the whole tap. A registered card requires a separate action to
open local travel details and a live authentication certificate match.
Login and registration skip travel files. Each later manual image read
has its own total.

### What Android reads today

| Operation on a Finnish personal card | Card work |
|---|---|
| Show a saved identity | None. The saved row provides display data. |
| Classify a resting tag | Read public information to choose the entry prompt. This does not establish a match to a registered chip. |
| Open an NFC identity | Establish CAN-PACE, read the live authentication certificate, classify activation and check usable credentials. Restore issuer material from a matching cache or discover it. |
| Check health on the same held channel | Reuse the authentication leaf for its validity start. Losing the channel ends this observation. |
| Advertise deferred signing | [Priming](../../app/src/main/java/fi/refineid/android/rapp/RappSigningEvidence.kt) can report `on_demand` from the profile and positive PIN 2 evidence. No signing certificate is fetched for that offer. |
| Select a document for signing | Match the live identity and check the qualified certificate under the [signing rules](0013-rapp-android.md#signing-availability). |
| Open local travel details | Check the selected card against the live authentication leaf. Read [travel files](0052-travel-document-reads.md) separately from login setup. |

### Comparing a registered tap with iPhone

The [iPhone trace](https://github.com/refineid/apple/blob/main/Documentation/design/nfc-reads.md#recognizing-a-registered-card)
measured nine replies for retaining an existing registration. It skipped
the initial master-file selection and addressed TokenInfo in the read
command. The two savings together were about 85 ms of card wait.
Recognition avoids fetching the certificate, issuer and activation
records. It leaves recovery and images for the operation that needs them.

**Android still reads the live authentication leaf on a new personal
card open.** [Android #113](https://github.com/refineid/android/issues/113)
tracks the shorter registered tap under [#75](https://github.com/refineid/android/issues/75).
Core's [bounded reader](https://github.com/refineid/core/blob/main/crates/pkcs15/src/fs/ops.rs)
explicitly selects EF.5032 and reads up to 32 bytes. The entire serial
must fit and match its registered encoding. A CAN, ATR, name or printed
number cannot establish this match. The serial alone cannot authorize
login, signing or a new registration.

Keep card commands and parsing in Core. Count Android discovery and any
reconnects as well as native open. A preliminary EF.CardAccess probe and
a fresh secure open can each read that file. Report both the complete
tap and the phases so that a shorter open cannot hide extra discovery
traffic. Compare the same operation on a fresh field, with the same
issuer cache state. Keep reader priority and invalidation on removal
under test. See the [Core timing format](https://github.com/refineid/core/blob/main/Documentation/architecture/nfc-timings.md)
and [physical card coverage](https://github.com/refineid/android/issues/114).

#### Finnish citizen issuer cache

For TLS presentation Android keeps one issuing CA and root pair in
private, backup-excluded storage. The record includes the authentication
certificate fingerprint from discovery. Every reuse requires the same
live certificate, a confirmed Finnish citizen profile, current dates,
CA constraints and a complete path selected by Core from that leaf
through the issuer to the self-signed root. This saves card transfers.
The cache confers no trust or authority to use a key.

On a miss Android tries EF.4336 and EF.4334, then Core directory
discovery if the pair is incomplete or invalid. A transport error ends
the read. USB, organization and Estonian cards keep their existing search.
A candidate replaces the saved pair only after PKCS#15 restoration and
acceptance of the same NFC open. Forgetting the registration deletes
the pair and cancels an outstanding update. An abandoned staging file
cannot supply the next open.

#### Older Finnish citizen card

One development phone read the same older card using built-in NFC with
no USB reader. After one read with an empty issuer cache, the app was
restarted twice without clearing the registration. Each run reached
the ready state without a PIN or signing operation.

| Setup operation | Exchanges | Time in card calls | Waiting to ready |
|---|---:|---:|---:|
| Empty issuer cache | 114 | 8.13 s | 8.77 s |
| First restart | 30 | 2.92 s | 3.35 s |
| Second restart | 30 | 2.93 s | 3.38 s |

The 84 avoided exchanges covered issuer discovery and restoration.
Deferring the qualified file separately removed 14 exchanges from the
previous 128-command setup on this card. The repeat opens still used
eight exchanges to establish the channel, ten for the authentication
certificate and twelve for live checks. The time in card calls sums
transceive durations, including the first call. The other column uses
the phone's waiting and ready events with the card already in place.
These timings exclude travel details, which require a separate request.

### Device measurements

The same activated Finnish personal card was read once on each side of
[Android #87](https://github.com/refineid/android/pull/87), on the same
Android phone with USB disconnected. Both reads succeeded. The holder
confirmed that the percentage advanced during the second read.

| Phase | Before, exchanges | After, exchanges | Before, card I/O | After, card I/O |
|---|---:|---:|---:|---:|
| Open through the last PACE round | 8 | 8 | 651.9 ms | 559.4 ms |
| Remaining open, including activation and issuer discovery | 125 | 24 | 4,926.9 ms | 971.2 ms |
| After open until ready | 22 | 20 | 852.7 ms | 629.9 ms |
| Total | 155 | 52 | 6,431.6 ms | 2,160.5 ms |

The main saving was after PACE. READ BINARY calls during open fell
from 106 to 15. Two later SELECT calls disappeared. The totals sum
time spent in transceive calls, excluding phone computation, waiting
for the tap and rendering. Values are rounded independently. One pair
of observations cannot predict latency on another card. A separate
basic passport read before the change took 23 exchanges and 1,312 ms
of card I/O.

The 52-exchange sample and the 30-exchange restarts above measured
opens through readiness on different cards. Neither measures the
narrower returning-card operation. Separate the issuer cache, card
generation, live health checks and timing boundaries before comparing.

For a read-only device check, start a basic read with the USB reader
disconnected. Check the identity row during a successful tap and lift
the document during another transfer. Verify that only the successful
read reaches 100%. Record only the profile, exchange counts and elapsed
times. Keep document contents, identifiers and credentials off the log.

### Why the first selection matters

[Public discovery](../../native/refineid-android-core/src/card_access.rs)
selects EF.CardAccess directly. An organization card can refuse a plain
master-file selection. The probe can repeat the public read once on a
card status refusal.

The [personal secure opener](../../native/refineid-android-core/src/contactless.rs)
has a different job. A card left in a preceding secure session can
reject the first plain command. On a second handshake over one
connection this happened immediately. `abort_stale_secure_messaging`
sends a credential-free SELECT MF before reading EF.CardAccess.
It accepts a card status refusal here but stops on transport failure.
This reset explains one of the eight commands through PACE in the
measured personal open. Any comparison with direct selection needs
both a fresh field and a second open on a resting card.

### Channel lifetime and authentication

[ContactlessSession](../../app/src/main/java/fi/refineid/android/nfc/ContactlessSession.kt)
can use the held channel while it is still connected. Reopening after a lost
channel requires a fresh PIN entry for authentication. A held PIN cannot
be used to reconnect.
A newly delivered tag handle alone proves no identity. The browser
service verifies the result against the selected certificate locally.
When USB and NFC are both ready, prefer USB for a new operation.
An operation in progress retains its original source.

## Access number rule

For a personal NFC open, use the access number locally on the phone.
The field starts empty and masked. A saved CAN stays out of the editor.
Only the device reading the card can ask for a missing CAN. A contact eID operation can use
the reader without CAN-PACE. Reading the travel application through
that same reader can still require the CAN. A paired request never
transports it. See [travel access and cache ownership](0052-travel-document-reads.md)
and the [organization credential paths](0047-organization-card-contactless.md#paths).

## Failure story

A refused personal CAN can require correction without spending a PIN
attempt. A file-selection refusal before PACE, a lost field and an
unreadable counter have different causes. Stop an interrupted operation.
On a CAN channel, preflight checks the live counter with a status query
that carries no PIN. Unknown status and the retry floor prevent PIN
submission. Never retry a credential automatically. Organization PACE
uses its own counter evidence for the opening credential.

Only export aggregate counts, durations and outcomes. Omit credentials,
credential lengths, identifiers, payloads, response values and retries.

## Verification

Rust unit tests lock the CAN shape gate, the PACE error mapping, the
`PACE_REJECTED` wire tags, and the unchanged USB vocabularies. Kotlin
unit tests lock the CAN custody type, the extended reply decoders, and
the recognition mapping. The full PACE handshake is verified by the
public core's own tests; this crate composes it.

## Physical evidence

On 2026-08-17, with a production old-generation card resting on the
physical Pixel 4 and its CAN entered on device, the session opener
completed in about three seconds: one PACE handshake, then the PKCS#15
selection, the RSA-3072 authentication-certificate read, and the
counter-safe PIN1 preflight (citizen scheme, full retries, consumer
authentication permitted) inside one secure-messaging session. The
debug browser harness then served the cached leaf to the TLS
client-certificate request, and one holder PIN produced an RSA-PSS
SHA-256 signature under secure messaging in about six seconds; local
verification against the cached certificate passed and the diagnostic
origin accepted the login. The same run had earlier demonstrated the
stale-session refusal documented above, in milliseconds, before the
single-handshake opener replaced the two-handshake connect. No PIN
retry was consumed and no identifying value was recorded.
