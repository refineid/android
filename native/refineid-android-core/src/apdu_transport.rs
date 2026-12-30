// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! APDU-only card transport for Android NFC ISO-DEP sessions.
//!
//! Kotlin moves one complete ISO-DEP APDU per call. This module retains only
//! the ISO 7816-4 response handling required above ISO-DEP: bounded `61xx`
//! `GET RESPONSE` chaining, one typed public wrong-Le (`6Cxx`) retry, and a
//! non-replayable credential path.

use refineid_apdu::iso7816::GetResponse;
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportErrorExt,
    TransportErrorKind, TransportOutcome,
};

const SW1_BYTES_AVAILABLE: u8 = 0x61;
const SW1_WRONG_LE: u8 = 0x6C;
const STATUS_WORD_LENGTH: usize = 2;
const CHAIN_BODY_MAXIMUM: usize = 1 << 16;

/// Result of exactly one Kotlin-owned ISO-DEP APDU exchange.
pub(crate) enum SingleExchangeOutcome {
    /// Raw card response including trailing SW1 and SW2.
    Response(Vec<u8>),
    /// Card left the RF field.
    NoCard,
    /// Transfer timed out with uncertain card state.
    TimeoutUnknownState,
    /// Card reset during the exchange.
    CardReset,
    /// Session framing was lost.
    ProtocolDesync,
    /// Reader or session disappeared.
    ReaderRemoved,
    /// Android backend failure without a more specific mapping.
    BackendFailure,
}

impl core::fmt::Debug for SingleExchangeOutcome {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Response(bytes) => formatter
                .debug_struct("Response")
                .field("length", &bytes.len())
                .finish(),
            Self::NoCard => formatter.write_str("NoCard"),
            Self::TimeoutUnknownState => formatter.write_str("TimeoutUnknownState"),
            Self::CardReset => formatter.write_str("CardReset"),
            Self::ProtocolDesync => formatter.write_str("ProtocolDesync"),
            Self::ReaderRemoved => formatter.write_str("ReaderRemoved"),
            Self::BackendFailure => formatter.write_str("BackendFailure"),
        }
    }
}

/// Distinct byte-moving entry points implemented by the NFC JNI callback object.
pub(crate) trait SingleBlockExchange {
    /// Move one replay-safe APDU.
    fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome;

    /// Move one credential-bearing APDU exactly once.
    fn exchange_credential(&mut self, block: &[u8]) -> SingleExchangeOutcome;
}

/// Adapter-local failures not already represented by [`TransportOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AndroidTransportError {
    /// Android reported a backend failure.
    Backend,
    /// A response continuation exceeded the ISO 7816 bound.
    ChainTooLong,
    /// A card repeatedly announced more data without returning any.
    ChainStalled,
}

impl core::fmt::Display for AndroidTransportError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Backend => formatter.write_str("Android card transport backend failed"),
            Self::ChainTooLong => formatter.write_str("card response chain exceeded 64 KiB"),
            Self::ChainStalled => formatter.write_str("card response chain made no progress"),
        }
    }
}

impl TransportErrorExt for AndroidTransportError {
    fn kind(&self) -> TransportErrorKind {
        match self {
            Self::Backend => TransportErrorKind::Backend,
            Self::ChainTooLong | Self::ChainStalled => TransportErrorKind::ProtocolDesync,
        }
    }
}

enum ParsedExchange {
    Response(ResponseApdu),
    Fault(TransportOutcome),
}

/// APDU-level `refineid-core` transport backed by a synchronous Android ISO-DEP mover.
pub(crate) struct ApduCardTransport<Exchange> {
    exchange: Exchange,
}

impl<Exchange> ApduCardTransport<Exchange> {
    /// Bind one ISO-DEP exchange callback.
    pub(crate) const fn new(exchange: Exchange) -> Self {
        Self { exchange }
    }

    /// Borrow the underlying byte-moving adapter.
    pub(crate) const fn exchange_ref(&self) -> &Exchange {
        &self.exchange
    }

    /// Return the byte-moving adapter after a bounded card operation.
    pub(crate) fn into_exchange(self) -> Exchange {
        self.exchange
    }
}

impl<Exchange: SingleBlockExchange> ApduCardTransport<Exchange> {
    fn send_public_wire(&mut self, wire: &[u8]) -> Result<ParsedExchange, AndroidTransportError> {
        parse_single_exchange(self.exchange.exchange_public(wire))
    }

    fn send_credential_wire(
        &mut self,
        wire: &[u8],
    ) -> Result<ParsedExchange, AndroidTransportError> {
        parse_single_exchange(self.exchange.exchange_credential(wire))
    }

    fn settle_response_chain(
        &mut self,
        first_body: Vec<u8>,
        first_le: u8,
    ) -> Result<TransportOutcome, AndroidTransportError> {
        let mut combined = first_body;
        let mut next_le = first_le;
        loop {
            let get_response = GetResponse {
                class: ApduClass::Plain,
                le: next_le,
            }
            .into_apdu();
            let response = match self.send_public_wire(get_response.as_bytes())? {
                ParsedExchange::Fault(fault) => return Ok(fault),
                ParsedExchange::Response(response) => response,
            };
            let progressed = !response.body.is_empty();
            let Some(combined_length) = combined.len().checked_add(response.body.len()) else {
                return Err(AndroidTransportError::ChainTooLong);
            };
            if combined_length > CHAIN_BODY_MAXIMUM {
                return Err(AndroidTransportError::ChainTooLong);
            }
            combined.extend_from_slice(&response.body);
            if response.sw1 != SW1_BYTES_AVAILABLE {
                return Ok(TransportOutcome::Response(ResponseApdu {
                    body: combined,
                    sw1: response.sw1,
                    sw2: response.sw2,
                }));
            }
            if !progressed {
                return Err(AndroidTransportError::ChainStalled);
            }
            next_le = response.sw2;
        }
    }

    fn finish_response(
        &mut self,
        response: ResponseApdu,
    ) -> Result<TransportOutcome, AndroidTransportError> {
        if response.sw1 == SW1_BYTES_AVAILABLE {
            self.settle_response_chain(response.body, response.sw2)
        } else {
            Ok(TransportOutcome::Response(response))
        }
    }
}

impl<Exchange: SingleBlockExchange> CardTransport for ApduCardTransport<Exchange> {
    type Error = AndroidTransportError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let mut corrected: Option<CommandApdu> = None;
        loop {
            let selected = corrected.as_ref().unwrap_or(command);
            let response = match self.send_public_wire(selected.as_bytes())? {
                ParsedExchange::Fault(fault) => return Ok(fault),
                ParsedExchange::Response(response) => response,
            };
            if response.sw1 == SW1_WRONG_LE
                && let Some(next) = selected.corrected_wrong_le(response.sw2)
            {
                corrected = Some(next);
                continue;
            }
            return self.finish_response(response);
        }
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        command.expose_wire(|wire| {
            let response = match self.send_credential_wire(wire)? {
                ParsedExchange::Fault(fault) => return Ok(fault),
                ParsedExchange::Response(response) => response,
            };
            self.finish_response(response)
        })
    }
}

fn parse_single_exchange(
    outcome: SingleExchangeOutcome,
) -> Result<ParsedExchange, AndroidTransportError> {
    match outcome {
        SingleExchangeOutcome::Response(mut bytes) => {
            if bytes.len() < STATUS_WORD_LENGTH {
                return Ok(ParsedExchange::Fault(TransportOutcome::ProtocolDesync));
            }
            let status_offset = bytes.len() - STATUS_WORD_LENGTH;
            let status = bytes.split_off(status_offset);
            let [sw1, sw2] = status.as_slice() else {
                return Ok(ParsedExchange::Fault(TransportOutcome::ProtocolDesync));
            };
            Ok(ParsedExchange::Response(ResponseApdu {
                body: bytes,
                sw1: *sw1,
                sw2: *sw2,
            }))
        }
        SingleExchangeOutcome::NoCard => Ok(ParsedExchange::Fault(TransportOutcome::NoCard)),
        SingleExchangeOutcome::TimeoutUnknownState => {
            Ok(ParsedExchange::Fault(TransportOutcome::TimeoutUnknownState))
        }
        SingleExchangeOutcome::CardReset => Ok(ParsedExchange::Fault(TransportOutcome::CardReset)),
        SingleExchangeOutcome::ProtocolDesync => {
            Ok(ParsedExchange::Fault(TransportOutcome::ProtocolDesync))
        }
        SingleExchangeOutcome::ReaderRemoved => {
            Ok(ParsedExchange::Fault(TransportOutcome::ReaderRemoved))
        }
        SingleExchangeOutcome::BackendFailure => Err(AndroidTransportError::Backend),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use refineid_apdu::iso7816::{DirectOffset15, GetResponse, ReadBinary, ReadBinaryOffset};
    use refineid_apdu::{
        ApduClass, CardTransport as _, CommandApdu, CommandHeader, CredentialBody,
        CredentialBodyError, CredentialCommand, TransportOutcome, UnvalidatedCredentialBlock,
    };

    use super::{
        AndroidTransportError, ApduCardTransport, SW1_WRONG_LE, SingleBlockExchange,
        SingleExchangeOutcome,
    };

    const SYNTHETIC_PIN: &[u8] = b"1234";
    const VERIFY_WIRE: &[u8] = &[0x00, 0x20, 0x00, 0x01, 0x04, b'1', b'2', b'3', b'4'];
    const CHUNK_LE: u8 = 2;
    const FIRST_CHUNK: &[u8] = &[0xAA, 0xBB];
    const LAST_CHUNK: &[u8] = &[0xCC, 0xDD];

    const SYNTHETIC_INSTRUCTION_VERIFY: u8 = 0x20;
    const SYNTHETIC_P2_VERIFY: u8 = 0x01;
    const SYNTHETIC_FIRST_LE: u8 = 0x10;
    const SYNTHETIC_SECOND_LE: u8 = 0x04;
    const ISO_SUCCESS_FIRST: u8 = 0x90;
    const ISO_SUCCESS_SECOND: u8 = 0x00;
    const SW1_BYTES_AVAILABLE: u8 = 0x61;

    #[derive(Debug, PartialEq, Eq)]
    enum ExchangePath {
        Public,
        Credential,
    }

    struct ExpectedExchange {
        path: ExchangePath,
        wire: Vec<u8>,
        outcome: SingleExchangeOutcome,
    }

    struct ScriptedExchange {
        steps: VecDeque<ExpectedExchange>,
    }

    impl ScriptedExchange {
        fn new(steps: Vec<ExpectedExchange>) -> Self {
            Self {
                steps: steps.into(),
            }
        }

        fn run(&mut self, path: ExchangePath, block: &[u8]) -> SingleExchangeOutcome {
            let Some(step) = self.steps.pop_front() else {
                panic!("unexpected exchange on {path:?} with {} bytes", block.len());
            };
            assert_eq!(step.path, path);
            assert_eq!(step.wire.as_slice(), block);
            step.outcome
        }
    }

    impl SingleBlockExchange for ScriptedExchange {
        fn exchange_public(&mut self, block: &[u8]) -> SingleExchangeOutcome {
            self.run(ExchangePath::Public, block)
        }

        fn exchange_credential(&mut self, block: &[u8]) -> SingleExchangeOutcome {
            self.run(ExchangePath::Credential, block)
        }
    }

    fn read_command(le: u8) -> CommandApdu {
        ReadBinary {
            class: ApduClass::Plain,
            offset: ReadBinaryOffset::Direct(DirectOffset15::try_new(0).expect("zero offset")),
            le,
        }
        .into_apdu()
    }

    fn verify_credential() -> Result<CredentialCommand, CredentialBodyError> {
        let mut block = UnvalidatedCredentialBlock::zeroed();
        block.buffer()[..SYNTHETIC_PIN.len()].copy_from_slice(SYNTHETIC_PIN);
        block.set_filled(SYNTHETIC_PIN.len());
        let body = CredentialBody::from_block(block)?;
        Ok(CredentialCommand::assemble(
            CommandHeader {
                class: ApduClass::Plain,
                instruction: SYNTHETIC_INSTRUCTION_VERIFY,
                p1: 0,
                p2: SYNTHETIC_P2_VERIFY,
            },
            body,
        ))
    }

    #[test]
    fn retries_wrong_le_once_and_chains_get_response() {
        let command = read_command(SYNTHETIC_FIRST_LE);
        let corrected = command
            .corrected_wrong_le(SYNTHETIC_SECOND_LE)
            .expect("corrected");
        let get_response = GetResponse {
            class: ApduClass::Plain,
            le: CHUNK_LE,
        }
        .into_apdu();

        let exchange = ScriptedExchange::new(vec![
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: command.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![SW1_WRONG_LE, SYNTHETIC_SECOND_LE]),
            },
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: corrected.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(
                    [FIRST_CHUNK, &[SW1_BYTES_AVAILABLE, CHUNK_LE]].concat(),
                ),
            },
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: get_response.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(
                    [LAST_CHUNK, &[ISO_SUCCESS_FIRST, ISO_SUCCESS_SECOND]].concat(),
                ),
            },
        ]);
        let mut transport = ApduCardTransport::new(exchange);

        let outcome = transport.transmit(&command).expect("transmit");
        let response = outcome.into_response().expect("response");
        assert_eq!(response.body, [FIRST_CHUNK, LAST_CHUNK].concat());
        assert!(response.is_ok());
        assert!(transport.into_exchange().steps.is_empty());
    }

    #[test]
    fn credential_exchange_never_retries_wrong_le() {
        let command = verify_credential().expect("credential");
        let expected_wire = VERIFY_WIRE.to_vec();
        let exchange = ScriptedExchange::new(vec![ExpectedExchange {
            path: ExchangePath::Credential,
            wire: expected_wire,
            outcome: SingleExchangeOutcome::Response(vec![SW1_WRONG_LE, 0]),
        }]);
        let mut transport = ApduCardTransport::new(exchange);

        let outcome = transport.transmit_credential(command).expect("credential");
        let response = outcome.into_response().expect("response");
        assert_eq!((response.sw1, response.sw2), (SW1_WRONG_LE, 0));
        assert!(transport.into_exchange().steps.is_empty());
    }

    #[test]
    fn rejects_stalled_response_chain() {
        let command = read_command(SYNTHETIC_FIRST_LE);
        let get_response = GetResponse {
            class: ApduClass::Plain,
            le: CHUNK_LE,
        }
        .into_apdu();
        let exchange = ScriptedExchange::new(vec![
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: command.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![SW1_BYTES_AVAILABLE, CHUNK_LE]),
            },
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: get_response.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![SW1_BYTES_AVAILABLE, CHUNK_LE]),
            },
        ]);
        let mut transport = ApduCardTransport::new(exchange);

        assert_eq!(
            transport.transmit(&command),
            Err(AndroidTransportError::ChainStalled)
        );
    }

    #[test]
    fn maps_truncated_response_to_protocol_desync() {
        let command = read_command(SYNTHETIC_FIRST_LE);
        let exchange = ScriptedExchange::new(vec![ExpectedExchange {
            path: ExchangePath::Public,
            wire: command.as_bytes().to_vec(),
            outcome: SingleExchangeOutcome::Response(vec![ISO_SUCCESS_FIRST]),
        }]);
        let mut transport = ApduCardTransport::new(exchange);

        assert_eq!(
            transport.transmit(&command),
            Ok(TransportOutcome::ProtocolDesync)
        );
    }
}
