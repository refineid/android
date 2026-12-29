# RAPP on Android

Status date: 2026-11-02. This describes the Android side of the Remote
Authorization Proxy Protocol: what exists now, why it is built this way, and
what the next agent has to do.

## Why Android needs it

RAPP is what lets a computer use a card it cannot read itself. The holder
presents the card to their phone, approves the operation there, and the
computer receives only the result. On Android that makes the phone the
authorizer: the card, the CAN, PIN 1 and PIN 2 stay on the device the holder
is holding, and a laptop needs no card reader at all.

Apple already implements both roles. Android implementing the same protocol is
what turns a proven pair of devices into a cross-platform one.

## Roles

The custodian is always a phone with NFC (owner decision). `RappDeviceRole` decides once per process: a device with NFC
whose built-in display is narrower than the `sw600dp` bound, or that folds,
is a phone and the custodian; a tablet, and any device without NFC, is a
computer, a requester only. A foldable stays a phone whichever way it is
open, and the display, not the window, decides, so split screen changes
nothing. On a computer the app starts no custodian listener; the identity
row of a device without NFC asks for a card in a reader and opens nothing.

The tablet is a complete requester. Its Remote Access row, shown with or
without a card, opens the pairing page with the holder's remote-use
switch and the pairing code entry. The switch starts off, keeps its
position, and moves only by the holder; off forgets the held pairing with
one bounded revocation attempt. Pairing another phone replaces the
pairing, again with one bounded attempt to the old phone
(`RappPairingSearch` tries each custodian in turn with the core's ledger).

With a pairing the requester browses the stream service and holds one
session per the requester view machine (idle, connecting, connected,
withdrawn, ended): it dials when the phone appears, when a consumer asks,
or within the 120 s redial window after a loss. A revoking close forgets
the pairing with the notice that the phone forgot this computer; a
withdrawal drops the identity until the next announcement; a violation
keeps the pairing without redialling; anything else is a loss. The UI
shows only the confirmed card or no remote card, never why the phone is
absent; the local card wins over the remote one where both are present. A
pairing idle for 30 days is destroyed silently, and the requester's
sessions record their time. The tablet dials over the stream transport
only; BLE and the suspension of remote use while a local card is present
are not implemented.

## Names

Every endpoint names itself on every pairing and session (section 4.3 items
3 and 4): `pairing.hello`, then `session.ready` from the custodian and
`session.hello` from the requester. `RappLocalName` reads the name afresh
each time: a phone sends its device name as its user set it in the system
settings, or its model name when none is set; a computer sends
`Android - <name>`. `RappDisplayName` is the one border for a name, 1 to 256
bytes of UTF-8 and not blank, shortened at a character boundary when the
device's name is longer. The core keeps the peer's latest name in the pair
record; the phone shows a computer under the name its pair record holds,
refreshed in the list of paired computers and in PIN prompts when the
computer's `session.hello` arrives. There is no nameless fallback.

`RappStoredPairs` loads every catalogued pairing through the core. A record
in a format the core no longer decodes is removed from the catalog and the
vault when the app starts, and its device pairs again; a debug build traces
the refusal once, as the record is gone after it.

The binding's flat action records are typed once, at the binding border:
`RappBridgeOutcome.from` turns each `RappBridgeAction` into a sealed outcome
with a checked `RappOperationId`, a typed `RappRequest`, a `RappCardStatus`
and a `RappAnswer`. A status records standalone scanner availability.
A present card also carries its authentication fingerprint, signing
availability and card-bound travel capability. `RappPairing.of`
does the same for pair-record metadata (`RappPairId`, role, and the
`Unconfirmed` or `Active` state). The rest of the app consumes
only these; raw bytes stay in transit to and from the binding and the
transport.

## Custodian behaviour

- The listener holds one session at a time. Operations take the card one
  at a time through one lock; an operation that finds it held by another
  session's operation is reported `queued` once (section 8.2 item 2).
- `card.status` follows `session.ready` before any operation runs, and again
  whenever the card, USB reader, signing availability or either
  [travel capability](0052-travel-document-reads.md#reader-and-identity-selection)
  changes. The phone holds a card in the USB reader from insertion until removal or the
  reader's detachment, and an NFC card from the holder adding it to the phone
  until the holder removes it there, named by its authentication
  certificate. `reader_attached` is true while a CCID reader is connected to
  the phone, with or without a card or the app's permission, and false
  otherwise, including while the phone serves an NFC card; detaching the
  reader leaves an added NFC card present. An operation the card did not
  answer ends with `card_error` and leaves presence unchanged; the next
  operation asks the holder to present the card again (section 8.4 item 1;
  core STPA CC-81).
- The first TLS or Web eID authentication on a paired computer asks the
  holder for PIN 1 on the unlocked phone. The prompt names the computer.
  Web eID also shows the full HTTPS origin. A visible PIN prompt reports
  `consent_shown` (RAPP v26.12.29 section 8.2 item 3).
- Successful authentication lets that same pairing authenticate again,
  including at another origin, while the same card remains in the same
  USB reader or continuously in the NFC field. A reconnect of the paired
  computer can use the same approval. A second computer, a new pairing
  or a local browser must obtain its own approval. A locked phone waits
  for unlock. There is no idle timeout.
- The phone binds the in-memory PIN 1 to the authenticated pairing,
  authentication certificate and reader insertion. Reuse requires a full
  counter for the card's numbering or an already verified card. The
  operation checks out the sole remote copy. Only a verified signature
  for a request that is still current can restore it. A card removal,
  unplug, NFC field loss, new tap, reader switch, revocation or refusal
  ends reuse. A saved NFC identity alone grants no permission.
- USB reuse requires a working card removal interrupt. Polling alone
  permits one authentication at a time. Losing the interrupt or receiving
  a slot change ends reuse even when a card is still present.
- Each Web eID request independently checks its origin and nonce hash,
  authentication certificate, live activation and PIN status. The phone
  verifies each returned signature. No PIN 1 command is replayed after
  cancellation or a lost response. PIN 2 is entered for each signature
  or approved batch (section 11 item 2).
- The native card session reads the PIN status with a header-only VERIFY
  before every verification and, without sending one, refuses one
  remaining attempt (the last try) and an out-of-range or unreadable
  status that is not "verified" (`check_retry_floor_with_scheme` in refineid-auth); the operation then ends
  as `retry_floor` and the holder is told the PUK can set a new PIN on the
  phone. At no attempts left or a blocked PIN the VERIFY goes out and the
  card answers for itself, spending nothing: the operation ends as
  `retry_floor` on the wire and the holder is told that PIN is blocked and
  the PUK resets it. A wrong PIN
  with at least two attempts left re-prompts on the phone with the count;
  the requester learns nothing of it (section 10.2).
- For a lost PIN 2 response, the phone can repeat the command once
  after the same card returns and the same retry count confirms the
  previous command spent no attempt. A lower count requires a new entry
  subject to the retry floor. Missing counts end the operation.
- Forgetting a pairing closes any open session with a best-effort
  `pairing_revoked` close and destroys the record and catalog entry at once.
  A received `pairing_revoked` close destroys the record at once; a computer
  sends it on its open session when its holder turns remote use off.
- A received `service_withdrawn` close is the computer's withdrawal, never a
  protocol violation (section 4.5 item 9). The session ends with its
  operation and any prompt for it, the phone answers only with the echo,
  and the pairing stays. The phone keeps no record that the computer is
  off: the Remote Access page shows no per-computer connection state, so
  nothing on screen changes beyond the prompt going away.
- Every close is acknowledged (section 7.1 item 7). A close the computer
  sends is acted on and answered with a close carrying the same reason, then
  the link closes. The phone's own close, turning Remote Access off
  (`service_withdrawn`) or forgetting a computer whose session is open
  (`pairing_revoked`), keeps the link for at most 1 second
  (`rapp_quit_withdrawal_bound_ms`) for the computer's echo, ignoring
  everything but a close; a withdrawal stops
  accepting connections and publishes the withdrawn record only then. An echo is never answered.
- Turning Remote Access off is withdrawal: every pairing is kept, and
  turning it on again serves at once under a fresh instance name, drawn by
  the core. The switch starts off, moves only by the holder's action and
  keeps its position.
- The phone never closes a session with `card_unavailable`: a phone that
  expects the card back reports presence through `card.status` (section 8.4
  item 5), so it never owes the re-announcement that close requires.
- A `sign_document` request for a package names the package and lists the
  files it holds (`contained_files`, section 9.3); the PIN 2 prompt names
  the package in its sentence and lists the files under it in container
  order, as a batch lists its documents.

## The protocol is not implemented here

`refineid-rapp` in the refineid-core repository (`crates/rapp`) is the
original protocol engine for RAPP framing, state transitions, role legality,
failure policy, and cryptography, and it is what Android links; nothing in
Kotlin decides protocol. The only RAPP combinations proven live so far are in
the Apple-native implementation (iPhone attaching a Mac, and iPad), built on
Apple platform transports and Swift protocol code. The Rust engine has not
been proven live between independent peers: treat the Apple implementation as
the behavioural reference, and expect the Rust engine to be simplified
against live-proven behaviour rather than treated as normative. It remains
the shared engine for platforms without a native implementation - Android
now, Linux as an intended future target.

Change the protocol in Rust first, make its tests pass, regenerate this
binding, and only then adapt the Android integration.

## What is in the repository

`native/refineid-rapp-android/` is a thin crate whose only job is to produce a
shared object for Android:

- It depends on `refineid-rapp` with the `bindings` feature and re-exports
  it, which links that crate's UniFFI scaffolding into a `cdylib`. The library
  crate itself builds as `rlib` and `staticlib` for the Apple binding and
  cannot produce a `.so` for Android on its own.
- The shared object must be named `librefineid_rapp.so`, because the
  generated binding loads its Rust side by the scaffolding crate's name. That
  is why this wrapper sets `[lib] name = "refineid_rapp"`.
- `src/bin/refineid-uniffi-bindgen-kotlin.rs` generates the binding, mirroring
  the Apple repository's Swift generator.
- The Kotlin binding, package `uniffi.refineid_rapp`, is not committed.
  `generateRappBinding` generates it into the app build directory from the
  host library that `buildRappHostDebug` builds from the same `Cargo.lock` as
  the device libraries, so the binding always matches the core revision the
  APK links.

The Gradle wiring in `app/build.gradle.kts`: `buildRappDebug` and
`buildRappRelease` run `cargo ndk` for `arm64-v8a` and `x86_64`, their output
directories are added as `jniLibs`, and the generated binding is added as a
generated Kotlin source directory of every variant. The binding calls Rust
through JNA, so `jna` with the `aar` artifact type is a dependency.

## Core revision

The Android native crates use the pinned Core submodule. Run
`git submodule update --init core` in a new checkout. Regenerate the
RAPP bindings after changing the pin. The phone and requester must
both speak RAPP v26.12.29 for this Web eID flow.

## Measured so far

- `refineid-rapp` compiles for `aarch64-linux-android` and
  `x86_64-linux-android` with the pinned 1.98.1 toolchain.
- The wrapper produces `librefineid_rapp.so` for both ABIs.
- The Kotlin binding generates from the built library and exposes the RAPP
  surface: `RappPairingBridge`, `RappSessionBridge`, `RappOperationBridge`,
  `RappPairRecord`, `RappPairVault`, and the operation and pairing value
  types.
- Gradle configures with the tasks registered.

### Proven Live on 2026-09-03

- **Devices**: Samsung Galaxy S22 (`SM-S901B`, Android 16) paired with Apple Mac
  (`m1`, macOS 26.6.2).
- **Physical Card**: Finnish Citizen Identity Card (FINEID S1, P-384 authentication
  profile).
- **Pairing Ceremony**: Mutual Noise XXpsk3 pairing completed over mDNS local
  TCP stream using a 6-digit numeric pairing code (verified at the time with an
  early pairing script since retired; the maintained automated pairing harness
  is `Scripts/rapp-tablet-pair.py`, see `doc/process/tablet-emulator.md`).
- **Connection Management**: Persistent storage in `RappPairCatalog` and
  `AndroidRappVault`. Paired computers can be removed individually from the UI;
  when all pairs are deleted, the background stream listener stops.
- **Card Status & Identity Reading**: Remote identity probe read the 1066-byte
  authentication certificate (`EF.4331`) over the stream relay in 540 ms.
- **Browser Authentication Signing**: Safari on macOS requested TLS 1.3 client
  certificate authentication for `https://card.refineid.fi`. The request routed
  through macOS `RefineIDRappTokenExtension` across the encrypted stream relay
  to the phone. The phone presented `RappAuthorizationDialog` ("Requested by m1"),
  verified PIN 1 on the physical card via NFC, and returned a valid 96-byte
  ECDSA P-384 hardware signature. Safari verified the signature and completed
  login.

## Signing availability

RAPP v26.12.29 reports signing separately from the authentication leaf.
Personal card setup on built-in NFC checks activation, PIN 2 retry
eligibility and the first-use flag on the channel that supplied the
authentication certificate. It skips the qualified file and prompts for
no PIN 2. Positive evidence on a registered citizen or Estonian card
permits `on_demand`. A previously checked, current signing certificate
for the exact same authentication certificate can keep `available`.
USB and organization cards still require their checked signing file.
Only confirmed first use permits `pin2_change_required`. Missing or
restricted credential evidence means `unavailable`. No retry count goes
to the requester.

After document selection, a requester may ask for the qualified file.
On a deferred read the phone matches the live authentication certificate
and profile, checks eligibility, and reads the qualified certificate on
one secure channel without submitting a PIN. A new channel must read the
identity again. The returned leaf belongs only to the uninterrupted
session and offer. It leaves `on_demand` unchanged. The local document
signer reads its own certificate during signing.

A stale selection could prompt for PIN 2 or spend a try on another card
([STPA CC-126](https://github.com/refineid/core/blob/main/Documentation/security/stpa-rapp.md)).
Check the offer again before a prompt and match the selected leaf again
before sending a credential. A different card, cancellation or field loss
cannot supply a selection. A confirmed missing or unusable file withdraws
signing for that registration. A later health check alone cannot clear
this finding. If a valid replacement differs from the selected certificate,
stop the operation and clear the selection. A subsequent healthy setup
can offer discovery again, including when a cached certificate expired.
PIN 1 login and document verification remain independent.

A saved NFC identity remains available when the contact slot is empty.
When switching between NFC and a ready USB card, check the new route's
authentication certificate first. An exact match keeps the identity
present in `card.status` while signing becomes `unavailable`. Check the
new route's signing evidence before offering signing again. The previous
selection ends even if the same card and signing certificate return.
A missing or different identity and a remove/reinsert on one reader
still end the previous presence. Discard read results after another
route change or a session change (RAPP v26.12.29 §8.4).

If the signing certificate read reports that the card has left the
field, the NFC worker closes the stale session before delivering that
result. A new tap must establish a working session with the selected
card. Cancelling the tap ends both reader waits. An unanswered read
expires after 20 seconds and ends the request. The late result is
discarded. The certificate request itself uses no PIN.

A pending local tap takes precedence over a remote request. Cancelling
a remote tap also ends its pending organization-card setup. The reader
checks the request generation again after connecting, before starting
the card operation or holding input for a later tap. A delayed failure
cannot restore a cancelled prompt or its input.

## Version mismatch

An incompatible RAPP offer never receives a code proof. Keep searching and
suggest updating both devices if no compatible peer answered. A protocol
violation that interrupts a user request suggests checking for updates.
Background discovery, failed handshakes and network loss remain silent.
