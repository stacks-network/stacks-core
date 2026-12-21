// Copyright (C) 2026 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Property tests for p2p message framing: how a connection turns the bytes a peer sends into
//! messages.
//!
//! A peer controls how its bytes are split across reads, so however a stream of messages is cut
//! up, the connection must deliver the same messages, in order. Malformed input after valid
//! messages, impossible payload lengths, bad signatures and floods of messages must be rejected
//! without panicking, and without losing the messages that came before them.

use std::collections::VecDeque;
use std::io::{self, Read};

use libstackerdb::StackerDBChunkData;
use proptest::prelude::*;
use proptest::sample::Index;
use stacks_common::codec::{StacksMessageCodec, MAX_MESSAGE_LEN, PREAMBLE_ENCODED_SIZE};
use stacks_common::types::chainstate::BurnchainHeaderHash;
use stacks_common::types::net::PeerAddress;
use stacks_common::util::hash::Hash160;
use stacks_common::util::secp256k1::{MessageSignature, Secp256k1PrivateKey, Secp256k1PublicKey};

use crate::net::connection::{ConnectionOptions, ConnectionP2P};
use crate::net::{
    Error as NetError, NackData, NeighborAddress, NeighborsData, PingData, PongData, StacksMessage,
    StacksMessageType, StacksP2P,
};

/// Size of one read from a connection (see `ConnectionInbox::recv_bytes()`)
const READ_SIZE: usize = 65536;

/// The key every test message is signed with
fn sender_key() -> Secp256k1PrivateKey {
    Secp256k1PrivateKey::from_seed(&[1])
}

fn connection(inbox_maxlen: usize) -> ConnectionP2P {
    let opts = ConnectionOptions {
        inbox_maxlen,
        ..ConnectionOptions::default()
    };
    ConnectionP2P::new(
        StacksP2P::new(),
        &opts,
        Some(Secp256k1PublicKey::from_private(&sender_key())),
    )
}

/// A stream that hands out its data in batches of chunks. Each `read()` returns (part of) one
/// chunk, and the end of each batch reads as `WouldBlock`, as if the peer had paused there. So
/// each `recv_data()` call receives one batch.
struct BatchedStream {
    batches: VecDeque<VecDeque<Vec<u8>>>,
}

impl BatchedStream {
    /// Cut `bytes` at `cuts` into chunks, and end a batch after chunk `i` if `breaks[i]` is set
    /// (or is missing).
    fn new(bytes: &[u8], cuts: &[Index], breaks: &[bool]) -> Self {
        let mut points: Vec<usize> = cuts.iter().map(|cut| cut.index(bytes.len())).collect();
        points.push(0);
        points.push(bytes.len());
        points.sort_unstable();
        points.dedup();

        let mut batches = VecDeque::new();
        let mut batch = VecDeque::new();
        for (i, window) in points.windows(2).enumerate() {
            batch.push_back(bytes[window[0]..window[1]].to_vec());
            if breaks.get(i).copied().unwrap_or(true) {
                batches.push_back(std::mem::take(&mut batch));
            }
        }
        if !batch.is_empty() {
            batches.push_back(batch);
        }
        Self { batches }
    }

    fn num_batches(&self) -> usize {
        self.batches.len()
    }
}

impl Read for BatchedStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(batch) = self.batches.front_mut() else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let Some(chunk) = batch.front_mut() else {
            self.batches.pop_front();
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let n = chunk.len().min(buf.len());
        buf[..n].copy_from_slice(&chunk[..n]);
        chunk.drain(..n);
        if chunk.is_empty() {
            batch.pop_front();
        }
        Ok(n)
    }
}

/// Feed every batch of `stream` to `conn`, stopping at the first error
fn deliver(conn: &mut ConnectionP2P, mut stream: BatchedStream) -> Result<(), NetError> {
    for _ in 0..stream.num_batches() {
        conn.recv_data(&mut stream)?;
    }
    Ok(())
}

fn drain(conn: &mut ConnectionP2P) -> Vec<StacksMessage> {
    std::iter::from_fn(|| conn.next_inbox_message()).collect()
}

fn encode_all(messages: &[StacksMessage]) -> Vec<u8> {
    messages
        .iter()
        .flat_map(|message| message.serialize_to_vec())
        .collect()
}

fn arb_neighbor() -> impl Strategy<Value = NeighborAddress> {
    (any::<[u8; 16]>(), any::<u16>(), any::<[u8; 20]>()).prop_map(|(addr, port, hash)| {
        NeighborAddress {
            addrbytes: PeerAddress(addr),
            port,
            public_key_hash: Hash160(hash),
        }
    })
}

/// Message payloads of very different sizes: a few bytes, a few kilobytes, and more than one read
fn arb_payload() -> impl Strategy<Value = StacksMessageType> {
    prop_oneof![
        any::<u32>().prop_map(|nonce| StacksMessageType::Ping(PingData { nonce })),
        any::<u32>().prop_map(|nonce| StacksMessageType::Pong(PongData { nonce })),
        any::<u32>().prop_map(|error_code| StacksMessageType::Nack(NackData { error_code })),
        prop::collection::vec(arb_neighbor(), 0..=128)
            .prop_map(|neighbors| StacksMessageType::Neighbors(NeighborsData { neighbors })),
        (
            any::<u32>(),
            any::<u32>(),
            prop::collection::vec(any::<u8>(), 0..=2 * READ_SIZE)
        )
            .prop_map(|(slot_id, slot_version, data)| {
                StacksMessageType::StackerDBChunk(StackerDBChunkData {
                    slot_id,
                    slot_version,
                    sig: MessageSignature::empty(),
                    data,
                })
            }),
    ]
}

/// A message signed by `sender_key()`
fn arb_message() -> impl Strategy<Value = StacksMessage> {
    (arb_payload(), any::<u32>(), 1..u64::MAX).prop_map(|(payload, seq, burn_block_height)| {
        let mut message = StacksMessage::new(
            1,
            2,
            burn_block_height,
            &BurnchainHeaderHash([0x11; 32]),
            burn_block_height - 1,
            &BurnchainHeaderHash([0x22; 32]),
            payload,
        );
        message.sign(seq, &sender_key()).unwrap();
        message
    })
}

/// Ways a stream can be cut into chunks and batches
fn arb_cuts() -> impl Strategy<Value = (Vec<Index>, Vec<bool>)> {
    (
        prop::collection::vec(any::<Index>(), 0..32),
        prop::collection::vec(any::<bool>(), 0..33),
    )
}

/// Payload lengths that no valid preamble can announce
fn arb_bad_payload_len() -> impl Strategy<Value = u32> {
    prop_oneof![
        0..5u32,
        Just(MAX_MESSAGE_LEN),
        Just(MAX_MESSAGE_LEN + 1),
        Just(u32::MAX),
        MAX_MESSAGE_LEN..=u32::MAX,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// However a stream of messages is cut into reads, the connection delivers the same messages
    /// in the same order
    #[test]
    fn prop_split_stream(
        messages in prop::collection::vec(arb_message(), 1..6),
        (cuts, breaks) in arb_cuts(),
    ) {
        let mut conn = connection(messages.len());
        let stream = BatchedStream::new(&encode_all(&messages), &cuts, &breaks);
        prop_assert!(deliver(&mut conn, stream).is_ok());
        prop_assert_eq!(drain(&mut conn), messages);
    }

    /// A message sent one byte at a time is delivered once its last byte arrives, and not before
    #[test]
    fn prop_one_byte_at_a_time(
        payload in prop_oneof![
            any::<u32>().prop_map(|nonce| StacksMessageType::Ping(PingData { nonce })),
            prop::collection::vec(arb_neighbor(), 0..=16)
                .prop_map(|neighbors| StacksMessageType::Neighbors(NeighborsData { neighbors })),
        ],
    ) {
        let mut message = StacksMessage::new(
            1,
            2,
            2,
            &BurnchainHeaderHash([0x11; 32]),
            1,
            &BurnchainHeaderHash([0x22; 32]),
            payload,
        );
        message.sign(1, &sender_key()).unwrap();
        let bytes = message.serialize_to_vec();

        let mut conn = connection(1);
        for (i, byte) in bytes.iter().enumerate() {
            prop_assert_eq!(conn.inbox_len(), 0, "delivered after {} of {} bytes", i, bytes.len());
            let mut stream = BatchedStream::new(&[*byte], &[], &[]);
            prop_assert!(conn.recv_data(&mut stream).is_ok());
        }
        prop_assert_eq!(drain(&mut conn), vec![message]);
    }

    /// Garbage after valid messages never makes the connection panic, and doesn't lose the
    /// messages that came before it
    #[test]
    fn prop_garbage_after_messages(
        messages in prop::collection::vec(arb_message(), 0..4),
        garbage in prop::collection::vec(any::<u8>(), 1..1024),
        (cuts, breaks) in arb_cuts(),
    ) {
        let mut bytes = encode_all(&messages);
        bytes.extend(garbage);

        let mut conn = connection(messages.len() + 1);
        let _ = deliver(&mut conn, BatchedStream::new(&bytes, &cuts, &breaks));
        let received = drain(&mut conn);
        prop_assert!(received.len() >= messages.len());
        prop_assert_eq!(&received[..messages.len()], &messages[..]);
    }

    /// A preamble announcing a payload length no message can have is rejected as soon as the
    /// preamble arrives, before any of the payload is waited for
    #[test]
    fn prop_bad_payload_len(message in arb_message(), payload_len in arb_bad_payload_len()) {
        let mut preamble = message.preamble.clone();
        preamble.payload_len = payload_len;
        let bytes = preamble.serialize_to_vec();
        prop_assert_eq!(bytes.len(), PREAMBLE_ENCODED_SIZE as usize);

        let mut conn = connection(1);
        let result = conn.recv_data(&mut BatchedStream::new(&bytes, &[], &[]));
        prop_assert!(result.is_err(), "accepted payload length {}", payload_len);
        prop_assert_eq!(conn.inbox_len(), 0);
    }

    /// A message signed with another key is rejected, and nothing is delivered
    #[test]
    fn prop_wrong_signature(message in arb_message(), seed in any::<[u8; 32]>()) {
        let other_key = Secp256k1PrivateKey::from_seed(&seed);
        prop_assume!(other_key != sender_key());
        let mut message = message;
        message.preamble.seq = 0;
        message.sign(1, &other_key).unwrap();

        let mut conn = connection(1);
        let result = conn.recv_data(&mut BatchedStream::new(&message.serialize_to_vec(), &[], &[]));
        prop_assert!(result.is_err());
        prop_assert_eq!(conn.inbox_len(), 0);
    }

    /// A flood of messages that don't fit in the inbox is refused, and the inbox doesn't grow
    /// much past its limit
    #[test]
    fn prop_inbox_flood(inbox_maxlen in 1..8usize, num_messages in 8..2000usize) {
        let messages: Vec<StacksMessage> = (0..num_messages)
            .map(|i| {
                let mut message = StacksMessage::new(
                    1,
                    2,
                    2,
                    &BurnchainHeaderHash([0x11; 32]),
                    1,
                    &BurnchainHeaderHash([0x22; 32]),
                    StacksMessageType::Ping(PingData { nonce: i as u32 }),
                );
                message.sign(i as u32, &sender_key()).unwrap();
                message
            })
            .collect();

        let mut conn = connection(inbox_maxlen);
        let result = deliver(&mut conn, BatchedStream::new(&encode_all(&messages), &[], &[]));
        prop_assert!(matches!(result, Err(NetError::InboxOverflow)), "{:?}", result);
        prop_assert!(
            conn.inbox_len() <= inbox_maxlen + 1,
            "inbox grew to {} with a limit of {}",
            conn.inbox_len(),
            inbox_maxlen
        );
    }
}
