# ADR 0040: CCID interrupt-driven events and slot protocol negotiation

Status: Accepted

Date: 2026-09-12

## Context

Android lacks a native operating system PC/SC daemon or smart-card slot manager.
All USB CCID reader interactions are managed directly by the application layer
over Android USB Host (`android.hardware.usb`).

Three hardware interoperability and latency challenges were identified across physical
readers:

1. **Card Removal Latency:**
   Previous card removal detection was coupled to active APDU transmission failures
   or periodic timer polling. When an identity card was physically removed from a
   connected reader, the application did not update immediately, leaving stale card
   and certificate state in the UI.

2. **Initial protocol on contact cards.**
   An ATR can offer T=0 first and T=1 as an option. On a TPDU reader
   the host frames commands. Choosing T=1 simply because it appears in
   the ATR can stop a card read before application selection.

3. **Descriptor Whitelist Over-constraint (HID OMNIKEY 3021):**
   The CCID functional descriptor parser previously mandated bit 1
   (`AUTOMATIC_PARAMETER_CONFIGURATION`, `0x02`) of `dwFeatures`. Standard CCID readers
   such as the HID OMNIKEY 3021 (`dwFeatures = 0x407B8`) omit bit 1 while fully supporting
   automatic PPS and APDU exchange, resulting in rejection with `INVALID_APDU_CONFIGURATION`.

## Decision

### 1. Interrupt-IN Event Monitoring

Per USB-IF CCID Specification Revision 1.1 Section 6.3, readers provide an Interrupt-IN
endpoint delivering slot change notifications (`RDR_to_PC_NotifySlotChange`, `0x50`) and
hardware error notifications (`RDR_to_PC_HardwareError`, `0x51`).

`CcidUsbSession` spawns a dedicated daemon thread (`refineid-ccid-interrupt`) when a
session is established. The thread performs synchronous USB bulk transfers against the
Interrupt-IN endpoint:

- On `RDR_to_PC_NotifySlotChange`, the slot state byte is inspected. If bit 0 indicates
  the card is absent (`(slotIccState & 0x01) == 0`), `cardRemoved` is marked and an
  instant removal callback dispatches to `UsbReaderController`.
- Both interrupt and polling paths invalidate the insertion generation on
  removal before publishing an empty slot. A poll of a confirmed empty
  slot leaves an NFC operation alone until the reader reports a change.
- For a failed power-on, Core recognizes an empty slot only when the
  reader reports both an absent card and ICC_MUTE. With an inactive
  card the same error code can indicate a timeout. Other failures
  retain their original meaning. See USB-IF CCID 1.1 Table 6.1-2.

### 2. Selecting the card protocol

Android delegates framing to Core's `refineid-ccid`. In negotiable mode
without PPS the first protocol in TD1 applies, with T=0 implicit when
TD1 is absent. TA2 selects specific mode. A TPDU reader that can
negotiate a different protocol autonomously needs positive evidence
of the negotiated protocol before Core can use it. Core refuses unknown
framing and unsupported T=1 block transfers.

With manual T=0 configuration the host needs known parameters and an
active T=0 reply. Failed resets invalidate the previous framing even
if the reader cannot power down. Core never retries a PIN command to
discover which protocol works.

See [ISO/IEC 7816-3:2006](https://www.iso.org/standard/38770.html)
sections 7.1, 8.2.3 and 8.3, and [USB-IF CCID 1.1](https://www.usb.org/document-library/smart-card-ccid-version-11)
Table 5-1 and sections 6.1.4 and 6.1.5.

### 3. CCID Descriptor Acceptance

`CcidFunctionalDescriptor` relaxes the `dwFeatures` validation rule to permit APDU-level
readers that support automatic activation and PPS without strictly requiring bit 1
(`AUTOMATIC_PARAMETER_CONFIGURATION`). This admits standard readers including the HID
OMNIKEY 3021.

### 4. Recovery on Transient Transport Errors

`UsbReaderController` permits `ReaderConnectionStatus.TRANSPORT_ERROR` in `shouldPoll`,
enabling automatic reconnection attempts if a reader interface briefly desynchronizes
or encounters an initial probe failure.

## Cross-Platform Alignment

This behavior matches findings on other RefineID platforms:

- **Apple (`refineid-apple`):** In `SmartCardProtocolNegotiation.swift`, CryptoTokenKit
  offers `[.any, .t0, .t1]` because readers botch multi-protocol negotiation when
  offered `.any` alone.
- **Unix (`refineid-unix`):** In `refineid-lib-pcsc`, `connect_resilient` tries
  `[Protocols::ANY, Protocols::T0, Protocols::T1]` to recover from `pcsc::Error::UnresponsiveCard`.
- **Core and Windows (`refineid-core`, `refineid-windows`):** Should adopt the same
  resilient protocol fallback on PC/SC connect to guard against multi-protocol ATR
  negotiation failures in direct PC/SC environments.
