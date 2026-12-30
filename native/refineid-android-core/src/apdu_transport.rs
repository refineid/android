// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! APDU-only card transport for Android NFC ISO-DEP sessions.
//!
//! Kotlin moves one complete ISO-DEP APDU per call. This module retains only
//! the ISO 7816-4 response handling required above ISO-DEP: bounded `61xx`
//! `GET RESPONSE` chaining, one typed public wrong-Le (`6Cxx`) retry, and a
//! non-replayable credential path.

use refineid_apdu::continuation::{ChainError, ResponseChain, SW1_WRONG_LE};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportErrorExt,
    TransportErrorKind, TransportOutcome,
};

const STATUS_WORD_LENGTH: usize = size_of::<u16>();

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

impl From<ChainError> for AndroidTransportError {
    fn from(error: ChainError) -> Self {
        match error {
            ChainError::Stalled => Self::ChainStalled,
            ChainError::TooLong | ChainError::IterationLimit => Self::ChainTooLong,
        }
    }
}

impl core::fmt::Display for AndroidTransportError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Backend => formatter.write_str("Android card transport backend failed"),
            Self::ChainTooLong => formatter.write_str("card response chain exceeded its limit"),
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

    fn finish_response(
        &mut self,
        mut chain: ResponseChain,
    ) -> Result<TransportOutcome, AndroidTransportError> {
        loop {
            let pending = match chain {
                ResponseChain::Complete(response) => {
                    return Ok(TransportOutcome::Response(response));
                }
                ResponseChain::More(pending) => pending,
            };
            // PendingResponse can only request GET RESPONSE. The original
            // command, including a credential, is never replayed here.
            chain = match self.send_public_wire(pending.command().as_bytes())? {
                ParsedExchange::Fault(fault) => return Ok(fault),
                ParsedExchange::Response(next) => pending.append(next)?,
            };
        }
    }
}

impl<Exchange: SingleBlockExchange> CardTransport for ApduCardTransport<Exchange> {
    type Error = AndroidTransportError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let mut chain = match self.send_public_wire(command.as_bytes())? {
            ParsedExchange::Fault(fault) => return Ok(fault),
            ParsedExchange::Response(response) => ResponseChain::start(response)?,
        };
        // Only the first validated response may request a corrected public read.
        if let ResponseChain::Complete(first) = &chain
            && first.sw1 == SW1_WRONG_LE
            && let Some(next) = command.corrected_wrong_le(first.sw2)
        {
            chain = match self.send_public_wire(next.as_bytes())? {
                ParsedExchange::Fault(fault) => return Ok(fault),
                ParsedExchange::Response(response) => ResponseChain::start(response)?,
            };
        }
        self.finish_response(chain)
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
            self.finish_response(ResponseChain::start(response)?)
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
        AndroidTransportError, ApduCardTransport, SingleBlockExchange, SingleExchangeOutcome,
    };

    const SYNTHETIC_PIN: &[u8] = b"1234";
    /// ISO/IEC 7816-4 VERIFY, plain class, ordinary verification and synthetic reference.
    const VERIFY_HEADER: &[u8] = &[0x00, 0x20, 0x00, 0x01];
    /// ISO/IEC 7816-4 wrong expected length, with correction in SW2.
    const SW1_WRONG_LE: u8 = 0x6C;
    const CHUNK_LE: u8 = 2;
    const FIRST_CHUNK: &[u8] = &[0xAA, 0xBB];
    const LAST_CHUNK: &[u8] = &[0xCC, 0xDD];

    /// ISO/IEC 7816-4 VERIFY instruction.
    const SYNTHETIC_INSTRUCTION_VERIFY: u8 = 0x20;
    /// ISO/IEC 7816-4 VERIFY, P1 for normal verification.
    const P1_VERIFY: u8 = 0x00;
    /// ISO/IEC 7816-4 command header, synthetic fixture field.
    const SYNTHETIC_P2_VERIFY: u8 = 0x01;
    const SYNTHETIC_FIRST_LE: u8 = 0x10;
    const SYNTHETIC_SECOND_LE: u8 = 0x04;
    /// ISO/IEC 7816-4 normal completion, SW1.
    const ISO_SUCCESS_FIRST: u8 = 0x90;
    /// ISO/IEC 7816-4 normal completion, SW2.
    const ISO_SUCCESS_SECOND: u8 = 0x00;
    /// ISO/IEC 7816-4 response status bytes SW1 and SW2.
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
            assert!(step.wire.as_slice() == block, "unexpected APDU on {path:?}");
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
                p1: P1_VERIFY,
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
    fn public_read_returns_a_second_wrong_le_without_retrying() {
        let command = read_command(SYNTHETIC_FIRST_LE);
        let corrected = read_command(SYNTHETIC_SECOND_LE);
        let mut transport = ApduCardTransport::new(ScriptedExchange::new(vec![
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: command.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![SW1_WRONG_LE, SYNTHETIC_SECOND_LE]),
            },
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: corrected.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![SW1_WRONG_LE, CHUNK_LE]),
            },
        ]));
        let result = transport
            .transmit(&command)
            .expect("transmit")
            .into_response()
            .expect("response");
        assert_eq!((result.sw1, result.sw2), (SW1_WRONG_LE, CHUNK_LE));
        assert!(transport.into_exchange().steps.is_empty());
    }

    #[test]
    fn credential_exchange_never_retries_wrong_le() {
        let command = verify_credential().expect("credential");
        let length = u8::try_from(SYNTHETIC_PIN.len()).expect("short credential");
        let expected_wire = [VERIFY_HEADER, &[length], SYNTHETIC_PIN].concat();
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
    fn rejects_oversized_first_response_before_any_continuation() {
        use refineid_apdu::continuation::EXTENDED_RESPONSE_DATA_MAX_BYTES;
        let command = read_command(CHUNK_LE);
        for status in [
            [ISO_SUCCESS_FIRST, ISO_SUCCESS_SECOND],
            [SW1_BYTES_AVAILABLE, CHUNK_LE],
            [SW1_WRONG_LE, SYNTHETIC_SECOND_LE],
        ] {
            let mut response = vec![0; EXTENDED_RESPONSE_DATA_MAX_BYTES + 1];
            response.extend_from_slice(&status);
            let mut transport =
                ApduCardTransport::new(ScriptedExchange::new(vec![ExpectedExchange {
                    path: ExchangePath::Public,
                    wire: command.as_bytes().to_vec(),
                    outcome: SingleExchangeOutcome::Response(response),
                }]));
            assert_eq!(
                transport.transmit(&command),
                Err(AndroidTransportError::ChainTooLong)
            );
        }
    }

    #[test]
    fn rejects_empty_success_after_continuation() {
        let command = read_command(CHUNK_LE);
        let mut transport = ApduCardTransport::new(ScriptedExchange::new(vec![
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: command.as_bytes().to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![SW1_BYTES_AVAILABLE, CHUNK_LE]),
            },
            ExpectedExchange {
                path: ExchangePath::Public,
                wire: GetResponse {
                    class: ApduClass::Plain,
                    le: CHUNK_LE,
                }
                .into_apdu()
                .as_bytes()
                .to_vec(),
                outcome: SingleExchangeOutcome::Response(vec![
                    ISO_SUCCESS_FIRST,
                    ISO_SUCCESS_SECOND,
                ]),
            },
        ]));
        assert_eq!(
            transport.transmit(&command),
            Err(AndroidTransportError::ChainStalled)
        );
    }

    #[test]
    fn bounds_continuations_after_a_single_credential_exchange() {
        use refineid_apdu::continuation::MAX_GET_RESPONSE_CHUNKS;
        let command = verify_credential().expect("credential");
        let length = u8::try_from(SYNTHETIC_PIN.len()).expect("short credential");
        let mut steps = vec![ExpectedExchange {
            path: ExchangePath::Credential,
            wire: [VERIFY_HEADER, &[length], SYNTHETIC_PIN].concat(),
            outcome: SingleExchangeOutcome::Response(vec![SW1_BYTES_AVAILABLE, CHUNK_LE]),
        }];
        let follow_up = GetResponse {
            class: ApduClass::Plain,
            le: CHUNK_LE,
        }
        .into_apdu();
        steps.extend((0..MAX_GET_RESPONSE_CHUNKS).map(|_| ExpectedExchange {
            path: ExchangePath::Public,
            wire: follow_up.as_bytes().to_vec(),
            outcome: SingleExchangeOutcome::Response(
                [FIRST_CHUNK, &[SW1_BYTES_AVAILABLE, CHUNK_LE]].concat(),
            ),
        }));
        let mut transport = ApduCardTransport::new(ScriptedExchange::new(steps));
        assert_eq!(
            transport.transmit_credential(command),
            Err(AndroidTransportError::ChainTooLong)
        );
        assert!(transport.into_exchange().steps.is_empty());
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
