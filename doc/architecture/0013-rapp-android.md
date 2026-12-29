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
of `Present(fingerprint)` or `Absent`, and a `RappAnswer`; `RappPairing.of`
does the same for pair-record metadata (`RappPairId`, role, and the
`Unconfirmed` or `Active` state). The rest of the app consumes
only these; raw bytes stay in transit to and from the binding and the
transport.

## Custodian behaviour

- The listener holds one session at a time. Operations take the card one
  at a time through one lock; an operation that finds it held by another
  session's operation is reported `queued` once (section 8.2 item 2).
- `card.status` follows `session.ready` before any operation runs, and again
  whenever the card or the USB card reader changes. Presence is the card the
  phone holds: a card in the USB reader from insertion until removal or the
  reader's detachment, and an NFC card from the holder adding it to the phone
  until the holder removes it there, named by its authentication
  certificate. `reader_attached` is true while a CCID reader is connected to
  the phone, with or without a card or the app's permission, and false
  otherwise, including while the phone serves an NFC card; detaching the
  reader leaves an added NFC card present. An operation the card did not
  answer ends with `card_error` and leaves presence unchanged; the next
  operation asks the holder to present the card again (section 8.4 item 1;
  core STPA CC-81).
- Reads ask the holder nothing. Authentication and document signing ask for
  their PIN on the phone, and entering it is the holder's consent; every PIN
  prompt on screen reports `consent_shown`. There is no other consent view
  (section 8.2 item 3). The prompt names the paired computer.
- For Web eID (RAPP v26.12.29 section 9.2) the unlocked phone also shows
  the complete HTTPS origin reported by the computer. The Core engine
  checks the digest against the origin and nonce hash. The phone matches
  the selected certificate again on the live card before sending PIN 1.
  Each attempt requires fresh input. A wrong PIN can prompt again locally
  with at least two tries left. Cancellation, a card switch or a lost
  response never causes an automatic retry. The phone neither takes a
  PIN from the TLS cache nor puts the Web eID entry there.
- For TLS, PIN 1 is asked once and held only in memory, never in storage, bound to
  the card that accepted it, named by its authentication certificate. It is
  held only when that card's PIN 1 counter read pristine before the VERIFY;
  otherwise it serves its one operation. A PIN 1 held for one card is never
  presented to another: that card has no held PIN and the holder is asked.
  It ends when the reader card is removed, the NFC card is removed from the
  phone or another card replaces it, the card rejects it, the card's counter
  reads below pristine or cannot be read, the holder clears it, or the
  process ends; while it is held a browser authentication runs with no
  prompt, on a locked phone once the holder has unlocked it (ADR 0040). A
  card in the reader whose status reads "verified" from the last
  VERIFY is at its try limit (FINEID S1 v4.2 section 3.5), so it keeps the
  hold. Opening Remote Access or starting to serve never asks for PIN 1; the
  first authentication a computer requests does. PIN 2 is asked for every
  signature or batch and never held (section 11 item 2; credential
  custody).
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
- Outside Web eID, a PIN command the card did not answer is sent again, once the card is
  back, only when the PIN's attempts read before and after, from the same
  card, show the card did not count it. Attempts that fell mean the card counted the PIN wrong: it is
  forgotten and the holder asked again, subject to the floor. Without both
  counts the PIN is not sent again and the operation ends with `card_error`;
  a held PIN 1 outlives the failure.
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
The bridge preserves `on_demand` for a peer that checks the qualified
certificate after document selection. This state grants no permission
to sign. Android uses its existing verified leaf for an `available`
offer and requires a separate selection on the same live session.
The phone reports `pin2_change_required` only for confirmed first use.
Without a usable PIN 2 and a current qualified certificate, it reports
`unavailable`. The reader owns its insertion and NFC evidence belongs to
the authentication certificate of the selected prime. No retry count goes
to the requester. A signing restriction preserves PIN 1 login and document
verification. Recheck the offer before a prompt and check the card again
before sending a credential.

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
