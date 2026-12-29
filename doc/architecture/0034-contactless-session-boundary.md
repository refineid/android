# ADR 0034: Contactless session boundary

Status: Accepted

Date: 2026-08-17

## Context

ADR 0033 proved contactless discovery and `EF.CardAccess` recognition.
Every FINEID PKCS#15 operation on the contactless interface is protected
by PACE with the card access number followed by secure messaging
(FINEID S4-2; BSI TR-03110). The public core carries both: the PACE
handshake produces session keys, and its secure-messaging layer is
itself a card transport, so the reviewed selection, certificate-read,
preflight, and one-shot signing operations run unchanged above it.

The existing JNI border is one-shot: each native call owns a complete
logical operation over a callback exchange, and no native state survives
the call. Holding a secure channel across calls would break that
property for session keys — the most sensitive state the app handles.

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

### Comparison with iPhone setup

Both platforms display a saved registration without a tap. When a personal
card opens on Android's built-in NFC reader, the phone checks its live
authentication certificate and activation. It keeps the PKCS#15 selection
for the initial credential check. Signing eligibility needs a positive
PIN 2 status. The phone defers the qualified certificate until document
selection. See [signing availability](0013-rapp-android.md#signing-availability).

The [iPhone flow](https://github.com/refineid/apple/blob/main/Documentation/design/nfc-reads.md)
also reads a complete chip serial from a 32-byte TokenInfo window.
Android still uses a full live authentication leaf for a new NFC channel.
[Core #141](https://github.com/refineid/core/issues/141) tracks recognition
using a bounded serial read.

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

[Android #75](https://github.com/refineid/android/issues/75) tracks
deferred signing, live recognition and independent phone measurements.
[Apple #138](https://github.com/refineid/apple/issues/138) tracks the
related iPhone work. The [extended read experiment](https://github.com/refineid/apple/issues/136)
is separate. Command counts from scripted tests do not establish device
timings.

For a read-only device check, start a basic read with the USB reader
disconnected. Check the identity row during a successful tap and lift
the document during another transfer. Verify that only the successful
read reaches 100%. Record only the profile, exchange counts and elapsed
times. Keep document contents, identifiers and credentials off the log.

A card left inside an earlier secure-messaging session refuses the next
plain command once: ISO 7816-4 terminates secure messaging when a plain
APDU arrives, and the production card rejects that terminating command
(observed on hardware; a second handshake on one connection failed in
milliseconds at its first plain exchange). Every secure-channel open
therefore begins with one replay-safe, credential-free SELECT MF whose
status word is deliberately not interpreted, returning any such
connection to plain state before PACE.

A PACE refusal is a first-class outcome. `AuthMismatch` and a
non-success handshake status word — almost always a wrong CAN — map to
one typed `PACE_REJECTED` value in each reply vocabulary, distinct from
transport faults, so the holder is told to check the CAN rather than
shown a generic error. The USB paths treat the value as a local
impossibility.

Kotlin owns the session shape. A discovered tag resting in the field is
retained, and a holder-entered CAN opens a session on the worker thread
through the single native opener. The NFC stack re-polls a resting card
after each closed connection; an open session survives that by adopting
the freshly delivered handle instead of tearing down. Card substitution
during adoption is safe because every operation starts with PACE
against the session CAN: a different card fails the handshake before
any credential could reach it. The session retains the CAN — collected
on device, held only as mutable memory, zeroized on card loss,
replacement, detach, and shutdown — beside the cached public
certificate. The PIN transfers to exactly one native call and is never
retained.

Browser login composes, not duplicates: the contactless session
implements the same `AuthenticationCardService` the USB controller
implements, including mandatory local verification against the cached
certificate. The debug browser harness takes a transport-neutral
readiness flag and is handed whichever service owns a ready card, USB
preferred when both are present.

The UI stays terse: a CAN field and Connect action after recognition,
Wrong CAN on a refused handshake, Ready with card presence once the
session holds the certificate. Qualified signing over contactless
remains out of scope (ADR 0013: MF traversal can tear the channel down).

## Access number rule

Contactless access to the card always needs its access number (CAN); a
card in the USB reader never does. When an operation, local or requested
from a paired computer, will run over NFC and no access number is known,
the phone asks for it, before the card is presented or as soon as it is
recognized. It never waits on the card in silence: the remote card prompt
shows the access number field, and the wait runs on to its limit while
the holder types. A request arriving while the app is in the background
reaches the holder through its notification, which opens that prompt.

The CAN is a secret like the PINs. Every CAN field starts empty and
hidden, with a reveal control for what the holder types; a remembered
CAN is never written back into a field, and an empty field submits the
remembered one.

While a remote operation waits, the prompt names what the reader is
doing (reading, card lost, access number needed or wrong), and any
recognized card whose access number is known is opened at once, so a
card presented during any wait completes that request. A wait ends after
30 seconds without a change in the reader's state and never later than
90 seconds after it began.

## Failure story

A wrong CAN never consumes a PIN retry; the holder corrects it and
reconnects. The rejected number is dropped without a trace: the next
entry opens with an empty field, with no cooldown, no countdown and no
prefilled digits, because a card that refused a CAN has nothing left to
say about it. Card loss at any stage closes the session, zeroizes the CAN,
and returns the reader to waiting; the resting card is rediscovered by
another tap. The signer's counter-safe gate is unchanged: preflight
refusal at the retry floor, exactly one VERIFY, no automatic credential
retry. Every channel here is opened by the CAN, so the floor reads the
counter with the header-only VERIFY over secure messaging, for PIN 1, PIN 2
and the PUK alike. refineid-core's record-floored paths belong to channels a
PIN or the PUK opened (`Pin1PaceChannel`, `Pin2PaceChannelOps`,
`PukPaceChannelOps`, `Pin2ChannelSignOps`); this path opens none, and a channel
opened by the CAN has no such record. A card that does not answer the probe
with a counter over secure messaging is refused as unreadable, with no PIN
sent. Debug traces record coarse results, lengths, and timings; never
CAN digits, PACE payloads, or secure-messaging material. Release builds
trace nothing.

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
