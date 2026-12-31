# ADR 0044: Card activation detected at the first tap

## Status

Accepted.

## Context

A personal FINEID card can carry a readable authentication certificate
before both PINs are activated. Check activation before publishing an
identity. On personal NFC, perform the check on the certificate's
CAN-PACE channel. USB contact and [organization NFC](0047-organization-card-contactless.md#activation-on-first-tap)
use their own entry paths. The organization probe can route to
activation before opening PACE.

FINEID S4-1 v4.2 section 4.6 defines two procedures. Under section 4.6.1
both PINs ship blocked, and the eight-digit activation PIN is the PUK: a
RESET RETRY COUNTER sets each new PIN. Under section 4.6.2 both PINs ship
set to one seven-digit preset activation PIN: a CHANGE REFERENCE DATA sets
each new PIN. The card enforces the entry length itself, and a wrong
length spends a try, so the procedure has to be known before any entry is
sent, and only the PINs the card still waits for may be asked for: under
section 4.6.2 the activation PIN stops being a PIN's value the moment that
PIN is changed. The rules are recorded in refineid-core's
[card activation reference](https://github.com/refineid/core/blob/main/Documentation/reference/card-activation.md).

## Decision

- **The core decides the scheme.** `refineid_auth::ActivationScheme::
  from_numbering_and_validity_start` is the one decision, from the card's
  resolved credential numbering and its authentication certificate's
  validity start. Organization numbering (FINEID S4-2 v4.0 section 4.2,
  the Idemia Cosmo X organization card) is section 4.6.1 whatever the
  date. Under citizen numbering the validity start decides: from
  13 January 2026 section 4.6.2, before it section 4.6.1. A citizen card
  whose validity start cannot be read has no confirmed scheme. A
  contactless open stops there. The native crate reads the validity start
  from the authentication leaf. Core receives the date and the resolved
  numbering. The chip generation, key family and issuer name cannot
  establish the scheme.
- **No identity before activation.** The personal NFC open reads the authentication
  certificate first, inside the secure channel after the PKCS#15
  selection, for its validity start. A card awaiting activation has no
  identity: the certificate serves the decision only, so no name is shown,
  nothing is stored for it but the access number, and nothing is offered
  to a browser or a paired computer.
- **Keep the first observation.** On a personal contactless open, `InitialProbe`
  carries the credential numbering and the PIN 1 status that established
  it. Core's `require_activated` uses that observation in the same session.
  On confirmation the open also uses it for the PIN 1 preflight. This
  read-only status query presents no PIN. It cannot authorize a later
  signature. Estonian cards follow their own credential rules.
- **Ask for individual targets only for activation.** When Core reports
  that activation is needed, `activation_needs` identifies the individual
  PINs that the form may offer. A refused channel, inconclusive activation
  or disagreement between these decisions stops the open with no identity
  and no guessed activation target.
- **The reply names the procedure.** The contactless open reply for a card
  awaiting activation is the scheme byte and the needs byte and nothing
  else, with the management reply's vocabulary; Kotlin refuses a reply with
  no scheme, no needs, or any other shape. Card management derives the entry
  length from the scheme and never submits an activation for a scheme it
  does not know, and the native side refuses the same. The activation PIN
  is validated against the scheme and carries it to the core's
  `activate_card`, which sends that scheme's commands.
- **Management stays inside the secure channel.** A card opened under PACE
  refuses a plain command and ends its channel. On a phone each management
  operation runs its own PACE handshake; on a USB reader's contactless
  antenna the session the open held carries every card command after the
  open: management, the qualified-certificate read, the PIN 2 preflight
  and both signatures.
- **Straight to the form.** A reading that says the card awaits activation
  opens the management screen immediately. Activation fields appear only
  once credential health identifies the scheme. Login and signing stay
  hidden while the selected card needs activation. The form is titled "Organisation card activation" for an
  organization card and "Identity card activation" otherwise. Back on a wired reader leaves the
  inserted card's activation row available. On phone NFC, either Back
  action ends the activation session and releases the reader for another
  document. Dismissal sends no activation or PIN command. Drop access for
  the dismissed personal card before accepting another tag. Leave any
  separate registered identity intact. Ask Android to ignore the dismissed
  [resting tag](https://developer.android.com/reference/android/nfc/NfcAdapter#ignore(android.nfc.Tag,int,android.nfc.NfcAdapter.OnTagRemovedListener,android.os.Handler))
  until it leaves the field. The identity row shows a
  chevron only where a tap opens a page, so the card-reading prompt has
  none.
- **Personal card access.** CAN-PACE proved the card access number against
  the card, so the open keeps it until NFC activation is dismissed or the
  card changes. The holder types it once, and a mismatch on a later tap
  forgets it as for any card. Whatever an earlier card left in memory or
  in the store, a name or a certificate, goes with it.
- **One name for the entry.** The credential in DVV's activation letter
  takes DVV's official name from the letters, under both procedures:
  "Activation PIN", Finnish "Aktivointitunnusluku", Swedish
  "Aktiveringskod" (definite "aktiveringskoden"). "Activation code" is
  not used, on screen or in the diagnostics report.
- **Signing waits for an identity.** The home screen offers document
  signing only with an identity read from an activated card.
- **Every build.** Activation is in release builds as in debug builds.

## STPA

Controller: the app at the first tap. Control action: route the holder to
the activation form, and later send the activation entry to the card.
Feedback: the credential numbering, the certificate's validity start, and
the per-PIN probes.

- UCA-1: the app sends an activation entry to a PIN the card has already
  set (H: a try spent on a value that cannot match). CC: the needs come from
  the card per PIN, the form asks only for the PINs still waiting, and a
  section 4.6.2 PIN without a readable flag is never served the entry.
- UCA-2: the app sends an entry of the wrong length, or over the wrong
  command, on a guessed scheme (H: a try spent). CC: the core decides the
  scheme from the numbering and the validity start; an undecided scheme
  gets no attempt, on either side of the bridge.
- UCA-3: a failed contactless reading routes the holder to the wrong
  screen or publishes a factory card. Require positive evidence for each
  route. The form rechecks the targets before it submits anything.
- UCA-4: the app sends a plain command to a card opened under PACE (H:
  the card ends the channel mid-operation). CC: while a reader holds the
  PACE session, every card command runs inside it, and the plain select
  and certificate read send nothing.

## Verification

The native registration tests exercise an activated card, a card needing
activation and inconclusive observations. They check the command sequence
without presenting any credential. These tests cover the opening decision.
[Personal registration](0034-contactless-session-boundary.md#what-android-reads-today)
already defers qualified certificate discovery when eligible.
[Live serial recognition](https://github.com/refineid/android/issues/113)
is separate from activation. A serial match cannot establish that both
Finnish PINs have been set.

A physical Android phone with a USB contact reader opened the
organization card activation form for a factory-state Finnish organization
card on 2026-12-27. The read-only check ended before any code entry.
It verifies detection and routing only.

Scripted: the validity start read from synthetic certificates in both time
forms, unreadable times, and malformed or truncated DER; the scheme
decision under organization numbering on both sides of the cutover and
without a date, under citizen numbering, and with no resolvable
numbering; activation refused without a scheme or with an entry of the
other scheme's length; held-session management, qualified-certificate
read, PIN 2 preflight and qualified signature with no held session
sending nothing; the open reply encoding and the Kotlin decoder with
scheme and needs, and the decoder's refusals.

## Consequences

Android classifies every card by the core's rule, decided in one place.
The native crate carries a small X.509 walk for the validity start, which
the public core excludes by design.
