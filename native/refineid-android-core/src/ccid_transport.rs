// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! USB CCID transport backed by [`refineid_ccid`] over Android's USB Host API.
//!
//! [`JniUsbHostTransport`] bridges [`refineid_ccid::UsbHostTransport`] to a
//! thin Kotlin `CcidUsbHostIo` callback (`bulkOut`, `bulkIn`, `controlTransfer`)
//! while zeroizing every transient Java byte array before releasing its local
//! reference. One active [`CcidCardTransport`] is held in [`HELD_CCID_SESSION`]
//! for the lifetime of the claimed USB interface so the CCID engine sequence
//! counter, ATR, negotiated protocol, and abort recovery state persist across
//! JNI calls.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use jni::objects::{Global, JByteArray, JObject, JValue};
use jni::{Env, JavaVM};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, TransportErrorExt, TransportErrorKind,
    TransportOutcome,
};
use refineid_ccid::{
    CcidCardTransport, CcidError, CcidExchangeLevel, CcidFunctionalDescriptor, CcidIoError,
    Operation, OperationResult, UsbHostTransport,
};

use crate::apdu_transport::{AndroidTransportError, ApduCardTransport};
use crate::jni_card_exchange::JniBlockExchange;

/// USB `bmRequestType` direction bit: device-to-host (IN).
const USB_DIRECTION_IN_MASK: u8 = 0x80;

/// Default single-slot index (`bSlot = 0`) for CCID interfaces.
const FIRST_CCID_SLOT: u8 = 0;

/// Reply tags for `NativeCcidSession.ccidConnectNative`.
pub(crate) const CCID_CONNECT_BRIDGE_ERROR: u8 = 0;
pub(crate) const CCID_CONNECT_READY: u8 = 1;
pub(crate) const CCID_CONNECT_NO_CARD: u8 = 2;
pub(crate) const CCID_CONNECT_CARD_ERROR: u8 = 3;
pub(crate) const CCID_CONNECT_DESCRIPTOR_ERROR: u8 = 4;
pub(crate) const CCID_CONNECT_TRANSPORT_ERROR: u8 = 5;

/// Wire codes for [`CcidExchangeLevel`] reported back to Kotlin diagnostics.
pub(crate) const CCID_EXCHANGE_LEVEL_CHARACTER: u8 = 0;
pub(crate) const CCID_EXCHANGE_LEVEL_TPDU: u8 = 1;
pub(crate) const CCID_EXCHANGE_LEVEL_SHORT_APDU: u8 = 2;
pub(crate) const CCID_EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU: u8 = 3;

/// Active USB CCID session held across JNI calls on the USB worker thread.
static HELD_CCID_SESSION: Mutex<Option<CcidCardTransport<JniUsbHostTransport>>> = Mutex::new(None);

/// JNI adapter implementing [`UsbHostTransport`] over Kotlin `CcidUsbHostIo`.
pub(crate) struct JniUsbHostTransport {
    vm: JavaVM,
    usb_io: Global<JObject<'static>>,
    bridge_failed: AtomicBool,
}

impl JniUsbHostTransport {
    /// Bind a `CcidUsbHostIo` Java callback as a global reference.
    pub(crate) fn new(env: &Env<'_>, usb_io: JObject<'_>) -> Result<Self, jni::errors::Error> {
        let vm = env.get_java_vm()?;
        let global = env.new_global_ref(usb_io)?;
        Ok(Self {
            vm,
            usb_io: global,
            bridge_failed: AtomicBool::new(false),
        })
    }

    /// Clear any stale bridge-failure latch before starting a fresh card call.
    pub(crate) fn reset_bridge_failed(&self) {
        self.bridge_failed.store(false, Ordering::SeqCst);
    }

    /// Whether a JNI allocation, lookup, invocation, or conversion failed.
    pub(crate) fn bridge_failed(&self) -> bool {
        self.bridge_failed.load(Ordering::SeqCst)
    }

    fn mark_bridge_failed(&self) {
        self.bridge_failed.store(true, Ordering::SeqCst);
    }
}

impl UsbHostTransport for JniUsbHostTransport {
    fn bulk_out(&mut self, endpoint: u8, data: &[u8], timeout_ms: u32) -> Result<usize, CcidError> {
        let timeout_i32 = i32::try_from(timeout_ms).unwrap_or(i32::MAX);
        let transferred = self.vm.attach_current_thread(|env| {
            let java_data = env.byte_array_from_slice(data)?;
            let call = env.call_method(
                self.usb_io.as_obj(),
                ::jni::jni_str!("bulkOut"),
                ::jni::jni_sig!((jint, [jbyte], jint) -> jint),
                &[
                    JValue::Int(i32::from(endpoint)),
                    JValue::Object(java_data.as_ref()),
                    JValue::Int(timeout_i32),
                ],
            );
            let cleared = clear_java_array(env, &java_data);
            env.delete_local_ref(java_data);
            cleared?;
            call?.i()
        });

        match transferred {
            Ok(count) if count >= 0 => {
                usize::try_from(count).map_err(|_| CcidError::Io(CcidIoError::ConnectionLost))
            }
            Ok(_) => Err(CcidError::Io(CcidIoError::ConnectionLost)),
            Err(_) => {
                self.mark_bridge_failed();
                Err(CcidError::Io(CcidIoError::ConnectionLost))
            }
        }
    }

    fn bulk_in(
        &mut self,
        endpoint: u8,
        buffer: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, CcidError> {
        let timeout_i32 = i32::try_from(timeout_ms).unwrap_or(i32::MAX);
        let result: Result<Option<Vec<u8>>, jni::errors::Error> =
            self.vm.attach_current_thread(|env| {
                let zeros = vec![0_u8; buffer.len()];
                let java_buf = env.byte_array_from_slice(&zeros)?;
                let call = env.call_method(
                    self.usb_io.as_obj(),
                    ::jni::jni_str!("bulkIn"),
                    ::jni::jni_sig!((jint, [jbyte], jint) -> jint),
                    &[
                        JValue::Int(i32::from(endpoint)),
                        JValue::Object(java_buf.as_ref()),
                        JValue::Int(timeout_i32),
                    ],
                );

                let count = match call.and_then(|v| v.i()) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = clear_java_array(env, &java_buf);
                        env.delete_local_ref(java_buf);
                        return Err(e);
                    }
                };

                let bytes = if count >= 0 {
                    let converted = env.convert_byte_array(&java_buf);
                    let cleared = clear_java_array(env, &java_buf);
                    env.delete_local_ref(java_buf);
                    cleared?;
                    let mut raw = converted?;
                    let len = usize::try_from(count).unwrap_or(0).min(raw.len());
                    raw.truncate(len);
                    Some(raw)
                } else {
                    let cleared = clear_java_array(env, &java_buf);
                    env.delete_local_ref(java_buf);
                    cleared?;
                    None
                };
                Ok(bytes)
            });

        match result {
            Ok(Some(mut bytes)) => {
                let copy_len = bytes.len().min(buffer.len());
                buffer[..copy_len].copy_from_slice(&bytes[..copy_len]);
                bytes.fill(0);
                Ok(copy_len)
            }
            Ok(None) => Err(CcidError::Io(CcidIoError::ConnectionLost)),
            Err(_) => {
                self.mark_bridge_failed();
                Err(CcidError::Io(CcidIoError::ConnectionLost))
            }
        }
    }

    fn control_transfer(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, CcidError> {
        let timeout_i32 = i32::try_from(timeout_ms).unwrap_or(i32::MAX);
        let is_in = (request_type & USB_DIRECTION_IN_MASK) != 0;
        let result: Result<Option<(usize, Vec<u8>)>, jni::errors::Error> =
            self.vm.attach_current_thread(|env| {
                let java_data = env.byte_array_from_slice(data)?;
                let call = env.call_method(
                    self.usb_io.as_obj(),
                    ::jni::jni_str!("controlTransfer"),
                    ::jni::jni_sig!((jint, jint, jint, jint, [jbyte], jint) -> jint),
                    &[
                        JValue::Int(i32::from(request_type)),
                        JValue::Int(i32::from(request)),
                        JValue::Int(i32::from(value)),
                        JValue::Int(i32::from(index)),
                        JValue::Object(java_data.as_ref()),
                        JValue::Int(timeout_i32),
                    ],
                );

                let count = match call.and_then(|v| v.i()) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = clear_java_array(env, &java_data);
                        env.delete_local_ref(java_data);
                        return Err(e);
                    }
                };

                if count < 0 {
                    let cleared = clear_java_array(env, &java_data);
                    env.delete_local_ref(java_data);
                    cleared?;
                    return Ok(None);
                }

                let transferred = usize::try_from(count).unwrap_or(0);
                let out_bytes = if is_in && !data.is_empty() {
                    let converted = env.convert_byte_array(&java_data);
                    let cleared = clear_java_array(env, &java_data);
                    env.delete_local_ref(java_data);
                    cleared?;
                    converted?
                } else {
                    let cleared = clear_java_array(env, &java_data);
                    env.delete_local_ref(java_data);
                    cleared?;
                    Vec::new()
                };
                Ok(Some((transferred, out_bytes)))
            });

        match result {
            Ok(Some((transferred, mut out_bytes))) => {
                if is_in && !data.is_empty() {
                    let copy_len = transferred.min(data.len()).min(out_bytes.len());
                    data[..copy_len].copy_from_slice(&out_bytes[..copy_len]);
                    out_bytes.fill(0);
                    Ok(copy_len)
                } else {
                    Ok(transferred)
                }
            }
            Ok(None) => Err(CcidError::Io(CcidIoError::ConnectionLost)),
            Err(_) => {
                self.mark_bridge_failed();
                Err(CcidError::Io(CcidIoError::ConnectionLost))
            }
        }
    }
}

fn clear_java_array(env: &Env<'_>, array: &JByteArray<'_>) -> Result<(), jni::errors::Error> {
    let length = array.len(env)?;
    if length == 0 {
        return Ok(());
    }
    let zeros = vec![0_i8; length];
    array.set_region(env, 0, &zeros)
}

/// Connect to a USB CCID interface, activate the card, and retain the transport.
///
/// Reply wire format:
/// - `[CCID_CONNECT_READY, exchange_level, max_msg_len (4 BE), features (4 BE)]`
/// - `[CCID_CONNECT_NO_CARD]` / `[CCID_CONNECT_CARD_ERROR]` /
///   `[CCID_CONNECT_DESCRIPTOR_ERROR]` / `[CCID_CONNECT_TRANSPORT_ERROR]` /
///   `[CCID_CONNECT_BRIDGE_ERROR]`
pub(crate) fn ccid_connect(
    env: &Env<'_>,
    raw_descriptors: &[u8],
    interface_number: u8,
    alternate_setting: u8,
    bulk_out_endpoint: u8,
    bulk_in_endpoint: u8,
    usb_io: JObject<'_>,
) -> Vec<u8> {
    // Release any previous CCID session before opening a new one.
    ccid_disconnect();

    let descriptor = match CcidFunctionalDescriptor::parse_from_usb_descriptors(
        raw_descriptors,
        interface_number,
        alternate_setting,
    ) {
        Ok(desc) => desc,
        Err(_) => return vec![CCID_CONNECT_DESCRIPTOR_ERROR],
    };

    let host = match JniUsbHostTransport::new(env, usb_io) {
        Ok(host) => host,
        Err(_) => return vec![CCID_CONNECT_BRIDGE_ERROR],
    };

    match CcidCardTransport::connect(
        host,
        &descriptor,
        interface_number,
        FIRST_CCID_SLOT,
        bulk_out_endpoint,
        bulk_in_endpoint,
    ) {
        Ok(transport) => {
            let reply = encode_ready_reply(&descriptor);
            if let Ok(mut slot) = HELD_CCID_SESSION.lock() {
                *slot = Some(transport);
                reply
            } else {
                vec![CCID_CONNECT_BRIDGE_ERROR]
            }
        }
        Err(error) => vec![map_connect_error(error)],
    }
}

/// Power off and drop the held USB CCID session, if any.
pub(crate) fn ccid_disconnect() {
    let taken = HELD_CCID_SESSION
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    if let Some(mut transport) = taken {
        let _ = transport.disconnect();
    }
}

/// Poll the held USB CCID slot via `PC_to_RDR_GetSlotStatus`.
pub(crate) fn ccid_is_card_present() -> bool {
    let Ok(mut guard) = HELD_CCID_SESSION.lock() else {
        return false;
    };
    let Some(transport) = guard.as_mut() else {
        return false;
    };
    transport.host().reset_bridge_failed();
    matches!(
        transport.execute_op(Operation::GetSlotStatus),
        Ok(OperationResult::SlotStatus { card_present: true })
    )
}

fn encode_ready_reply(descriptor: &CcidFunctionalDescriptor) -> Vec<u8> {
    let level = match descriptor.exchange_level() {
        CcidExchangeLevel::Character => CCID_EXCHANGE_LEVEL_CHARACTER,
        CcidExchangeLevel::Tpdu => CCID_EXCHANGE_LEVEL_TPDU,
        CcidExchangeLevel::ShortApdu => CCID_EXCHANGE_LEVEL_SHORT_APDU,
        CcidExchangeLevel::ShortAndExtendedApdu => CCID_EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU,
    };
    let max_len = u32::try_from(descriptor.maximum_message_length()).unwrap_or(u32::MAX);
    let features = descriptor.features();
    [
        &[CCID_CONNECT_READY, level][..],
        &max_len.to_be_bytes(),
        &features.to_be_bytes(),
    ]
    .concat()
}

fn map_connect_error(error: CcidError) -> u8 {
    match error {
        CcidError::CardRemoved => CCID_CONNECT_NO_CARD,
        CcidError::Atr(_) | CcidError::UnsupportedProtocol => CCID_CONNECT_CARD_ERROR,
        CcidError::TruncatedDescriptorHeader
        | CcidError::InvalidDescriptorLength
        | CcidError::TruncatedDescriptor
        | CcidError::InvalidInterfaceDescriptor
        | CcidError::MissingCcidDescriptor
        | CcidError::CcidDescriptorTooShort
        | CcidError::UnsupportedExchangeLevel
        | CcidError::InvalidExchangeLevel
        | CcidError::InvalidApduConfiguration
        | CcidError::MessageLengthOutOfRange
        | CcidError::TransferMessageBoundTooSmall
        | CcidError::InvalidCcidDescriptor(_) => CCID_CONNECT_DESCRIPTOR_ERROR,
        _ => CCID_CONNECT_TRANSPORT_ERROR,
    }
}

/// Unified transport error across NFC ISO-DEP and USB CCID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DispatchTransportError {
    /// NFC ISO-DEP APDU adapter error.
    IsoDep(AndroidTransportError),
    /// USB CCID transport error from [`refineid_ccid`].
    Ccid(CcidError),
}

impl core::fmt::Display for DispatchTransportError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::IsoDep(err) => err.fmt(formatter),
            Self::Ccid(err) => err.fmt(formatter),
        }
    }
}

impl TransportErrorExt for DispatchTransportError {
    fn kind(&self) -> TransportErrorKind {
        match self {
            Self::IsoDep(err) => err.kind(),
            Self::Ccid(err) => err.kind(),
        }
    }
}

/// Unified [`CardTransport`] dispatching between NFC ISO-DEP and held USB CCID.
pub(crate) enum DispatchTransport<'a, 'env, 'local> {
    /// Per-call NFC ISO-DEP APDU transport.
    IsoDep(ApduCardTransport<JniBlockExchange<'env, 'local>>),
    /// Held USB CCID transport backed by [`refineid_ccid::CcidCardTransport`].
    Ccid(&'a mut CcidCardTransport<JniUsbHostTransport>),
}

impl DispatchTransport<'_, '_, '_> {
    /// Whether the underlying JNI bridge failed during the operation.
    pub(crate) fn bridge_failed(&self) -> bool {
        match self {
            Self::IsoDep(transport) => transport.bridge_failed(),
            Self::Ccid(transport) => transport.host().bridge_failed(),
        }
    }
}

impl ApduCardTransport<JniBlockExchange<'_, '_>> {
    /// Whether the underlying JNI block exchange failed.
    pub(crate) fn bridge_failed(&self) -> bool {
        self.exchange_ref().bridge_failed()
    }
}

impl CardTransport for DispatchTransport<'_, '_, '_> {
    type Error = DispatchTransportError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        match self {
            Self::IsoDep(transport) => transport
                .transmit(command)
                .map_err(DispatchTransportError::IsoDep),
            Self::Ccid(transport) => transport
                .transmit(command)
                .map_err(DispatchTransportError::Ccid),
        }
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        match self {
            Self::IsoDep(transport) => transport
                .transmit_credential(command)
                .map_err(DispatchTransportError::IsoDep),
            Self::Ccid(transport) => transport
                .transmit_credential(command)
                .map_err(DispatchTransportError::Ccid),
        }
    }
}

/// Run one card operation over either NFC ISO-DEP (when `callback` is non-null)
/// or the held USB CCID session (when `callback` is null).
///
/// Returns `None` if `callback` is null and no USB CCID session is active (or
/// the session mutex is poisoned), which callers map to their `BRIDGE_ERROR`.
pub(crate) fn with_dispatch_transport<'local, R>(
    env: &mut Env<'local>,
    callback: JObject<'local>,
    operation: impl FnOnce(DispatchTransport<'_, '_, 'local>) -> (R, bool),
) -> Option<(R, bool)> {
    if callback.is_null() {
        let mut guard = HELD_CCID_SESSION.lock().ok()?;
        let ccid = guard.as_mut()?;
        ccid.host().reset_bridge_failed();
        Some(operation(DispatchTransport::Ccid(ccid)))
    } else {
        let exchange = JniBlockExchange::new(env, callback);
        let transport = ApduCardTransport::new(exchange);
        Some(operation(DispatchTransport::IsoDep(transport)))
    }
}

/// Run a borrowing card operation over either NFC ISO-DEP or the held USB CCID session.
pub(crate) fn with_dispatch_transport_mut<'local, R>(
    env: &mut Env<'local>,
    callback: JObject<'local>,
    operation: impl FnOnce(&mut DispatchTransport<'_, '_, 'local>) -> R,
) -> Option<(R, bool)> {
    with_dispatch_transport(env, callback, |mut transport| {
        let result = operation(&mut transport);
        let bridge_failed = transport.bridge_failed();
        (result, bridge_failed)
    })
}

#[cfg(test)]
mod tests {
    use refineid_apdu::{TransportErrorExt, TransportErrorKind};
    use refineid_ccid::descriptor::{
        AUTOMATIC_ACTIVATION, AUTOMATIC_PARAMETER_CONFIGURATION, CCID_FUNCTIONAL_DESCRIPTOR_LENGTH,
        CCID_FUNCTIONAL_DESCRIPTOR_TYPE, CCID_INTERFACE_CLASS, FEATURES_OFFSET,
        MAXIMUM_MESSAGE_LENGTH_OFFSET, PROTOCOL_T0, PROTOCOLS_OFFSET,
        SHORT_AND_EXTENDED_APDU_EXCHANGE, TPDU_EXCHANGE, USB_INTERFACE_DESCRIPTOR_LENGTH,
        USB_INTERFACE_DESCRIPTOR_TYPE,
    };
    use refineid_ccid::{CcidError, CcidFunctionalDescriptor, CcidIoError};

    use super::{
        CCID_CONNECT_CARD_ERROR, CCID_CONNECT_DESCRIPTOR_ERROR, CCID_CONNECT_NO_CARD,
        CCID_CONNECT_READY, CCID_CONNECT_TRANSPORT_ERROR,
        CCID_EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU, CCID_EXCHANGE_LEVEL_TPDU,
        DispatchTransportError, encode_ready_reply, map_connect_error,
    };

    fn synthetic_usb_descriptors(
        interface_number: u8,
        alternate_setting: u8,
        exchange_bits: u32,
        max_message_len: u32,
    ) -> Vec<u8> {
        let mut iface = [0_u8; USB_INTERFACE_DESCRIPTOR_LENGTH];
        let [length, kind, number, alternate, _, class, ..] = &mut iface;
        *length = USB_INTERFACE_DESCRIPTOR_LENGTH as u8;
        *kind = USB_INTERFACE_DESCRIPTOR_TYPE;
        *number = interface_number;
        *alternate = alternate_setting;
        *class = CCID_INTERFACE_CLASS;

        let mut ccid = [0_u8; CCID_FUNCTIONAL_DESCRIPTOR_LENGTH];
        ccid[0] = CCID_FUNCTIONAL_DESCRIPTOR_LENGTH as u8;
        ccid[1] = CCID_FUNCTIONAL_DESCRIPTOR_TYPE;
        ccid[PROTOCOLS_OFFSET..PROTOCOLS_OFFSET + size_of::<u32>()]
            .copy_from_slice(&PROTOCOL_T0.to_le_bytes());
        let features = exchange_bits | AUTOMATIC_ACTIVATION | AUTOMATIC_PARAMETER_CONFIGURATION;
        ccid[FEATURES_OFFSET..FEATURES_OFFSET + size_of::<u32>()]
            .copy_from_slice(&features.to_le_bytes());
        ccid[MAXIMUM_MESSAGE_LENGTH_OFFSET..MAXIMUM_MESSAGE_LENGTH_OFFSET + size_of::<u32>()]
            .copy_from_slice(&max_message_len.to_le_bytes());

        [iface.as_slice(), ccid.as_slice()].concat()
    }

    #[test]
    fn encodes_ready_reply_with_parsed_descriptor_fields() {
        const EXTENDED_MAX: u32 = 271;
        const TPDU_MAX: u32 = 270;
        let raw = synthetic_usb_descriptors(1, 0, SHORT_AND_EXTENDED_APDU_EXCHANGE, EXTENDED_MAX);
        let desc = CcidFunctionalDescriptor::parse_from_usb_descriptors(&raw, 1, 0)
            .expect("valid descriptor");
        let expected_features = SHORT_AND_EXTENDED_APDU_EXCHANGE
            | AUTOMATIC_ACTIVATION
            | AUTOMATIC_PARAMETER_CONFIGURATION;
        let expected = [
            &[
                CCID_CONNECT_READY,
                CCID_EXCHANGE_LEVEL_SHORT_AND_EXTENDED_APDU,
            ][..],
            &EXTENDED_MAX.to_be_bytes(),
            &expected_features.to_be_bytes(),
        ]
        .concat();
        assert_eq!(encode_ready_reply(&desc), expected);

        let raw_tpdu = synthetic_usb_descriptors(0, 0, TPDU_EXCHANGE, TPDU_MAX);
        let desc_tpdu = CcidFunctionalDescriptor::parse_from_usb_descriptors(&raw_tpdu, 0, 0)
            .expect("valid tpdu descriptor");
        let reply_tpdu = encode_ready_reply(&desc_tpdu);
        assert_eq!(reply_tpdu[1], CCID_EXCHANGE_LEVEL_TPDU);
    }

    #[test]
    fn maps_connect_errors_to_distinct_wire_codes() {
        assert_eq!(
            map_connect_error(CcidError::CardRemoved),
            CCID_CONNECT_NO_CARD
        );
        assert_eq!(
            map_connect_error(CcidError::UnsupportedProtocol),
            CCID_CONNECT_CARD_ERROR
        );
        assert_eq!(
            map_connect_error(CcidError::MissingCcidDescriptor),
            CCID_CONNECT_DESCRIPTOR_ERROR
        );
        assert_eq!(
            map_connect_error(CcidError::Timeout),
            CCID_CONNECT_TRANSPORT_ERROR
        );
        assert_eq!(
            map_connect_error(CcidError::Io(CcidIoError::ConnectionLost)),
            CCID_CONNECT_TRANSPORT_ERROR
        );
    }

    #[test]
    fn dispatch_error_preserves_ccid_transport_error_kind() {
        assert_eq!(
            DispatchTransportError::Ccid(CcidError::CardRemoved).kind(),
            TransportErrorKind::NoCard
        );
        assert_eq!(
            DispatchTransportError::Ccid(CcidError::Timeout).kind(),
            TransportErrorKind::TimeoutUnknownState
        );
        assert_eq!(
            DispatchTransportError::Ccid(CcidError::Io(CcidIoError::ConnectionLost)).kind(),
            TransportErrorKind::Backend
        );
    }
}
