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

//! Property tests for the p2p message codec.
//!
//! Every byte a remote peer sends goes through these decoders, before the peer has authenticated.
//! The properties are:
//!
//! - any message we can encode decodes back to the same message, through both
//!   `StacksMessage::consensus_deserialize()` and the path the node uses for received bytes
//!   (`StacksP2P::read_preamble()` followed by `StacksP2P::read_payload()`);
//! - decoding corrupted messages, or random bytes in place of a preamble or a payload, never
//!   panics;
//! - whenever corrupted bytes do decode, the result can be encoded again, and decoding that gives
//!   back the same message.

use std::io::Cursor;
use std::sync::LazyLock;

use clarity::types::StacksEpochId;
use clarity::vm::types::QualifiedContractIdentifier;
use clarity::vm::ContractName;
use libstackerdb::StackerDBChunkData;
use proptest::prelude::*;
use proptest::sample::{select, subsequence, Index};
use stacks_common::bitvec::BitVec;
use stacks_common::codec::{
    StacksMessageCodec, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, MAX_RELAYERS_LEN, PREAMBLE_ENCODED_SIZE,
};
use stacks_common::types::chainstate::{BurnchainHeaderHash, StacksAddress, StacksBlockId};
use stacks_common::types::net::PeerAddress;
use stacks_common::types::StacksPublicKeyBuffer;
use stacks_common::util::hash::Hash160;
use stacks_common::util::secp256k1::{MessageSignature, Secp256k1PrivateKey};

use crate::chainstate::burn::ConsensusHash;
use crate::chainstate::nakamoto::NakamotoBlock;
use crate::chainstate::stacks::test::{
    codec_all_transactions, make_codec_test_block, make_codec_test_microblock,
    make_codec_test_nakamoto_block,
};
use crate::chainstate::stacks::{
    StacksBlock, StacksMicroblock, StacksTransaction, TransactionAnchorMode,
    TransactionPostConditionMode, TransactionVersion,
};
use crate::core::{CHAIN_ID_MAINNET, CHAIN_ID_TESTNET};
use crate::net::stackerdb::STACKERDB_INV_MAX;
use crate::net::{
    BlocksAvailableData, BlocksData, BlocksDatum, BlocksInvData, GetBlocksInv, GetNakamotoInvData,
    GetPoxInv, HandshakeAcceptData, HandshakeData, MicroblocksData, NackData, NakamotoBlocksData,
    NakamotoInvData, NatPunchData, NeighborAddress, NeighborsData, PingData, PongData, PoxInvData,
    Preamble, ProtocolFamily, RelayData, StackerDBChunkInvData, StackerDBGetChunkData,
    StackerDBGetChunkInvData, StackerDBHandshakeData, StackerDBPushChunkData, StacksMessage,
    StacksMessageID, StacksMessageType, StacksP2P, BLOCKS_AVAILABLE_MAX_LEN, BLOCKS_PUSHED_MAX,
    GETPOXINV_MAX_BITLEN, MAX_NEIGHBORS_DATA_LEN, NAKAMOTO_BLOCKS_PUSHED_MAX,
};
use crate::util_lib::strings::UrlString;

/// Encoded size of an empty relayers vector (its u32 length prefix)
const EMPTY_RELAYERS_LEN: usize = 4;

// Chain objects (transactions and blocks) are too involved to generate from scratch, so messages
// that carry them pick from the fixtures the chainstate codec tests already use.

static TRANSACTIONS: LazyLock<Vec<StacksTransaction>> = LazyLock::new(|| {
    let mut txs = vec![];
    for (version, chain_id) in [
        (TransactionVersion::Mainnet, CHAIN_ID_MAINNET),
        (TransactionVersion::Testnet, CHAIN_ID_TESTNET),
    ] {
        txs.extend(codec_all_transactions(
            &version,
            chain_id,
            &TransactionAnchorMode::OnChainOnly,
            &TransactionPostConditionMode::Allow,
            StacksEpochId::latest(),
        ));
    }
    txs
});

static BLOCKS: LazyLock<Vec<StacksBlock>> = LazyLock::new(|| {
    (1..=3)
        .map(|num_txs| make_codec_test_block(num_txs, StacksEpochId::latest()))
        .collect()
});

static MICROBLOCKS: LazyLock<Vec<StacksMicroblock>> =
    LazyLock::new(|| (1..=3).map(make_codec_test_microblock).collect());

static NAKAMOTO_BLOCKS: LazyLock<Vec<NakamotoBlock>> = LazyLock::new(|| {
    (0..3u8)
        .map(|seed| {
            make_codec_test_nakamoto_block(
                StacksEpochId::latest(),
                &Secp256k1PrivateKey::from_seed(&[seed]),
            )
        })
        .collect()
});

/// Every message ID the decoder accepts
static MESSAGE_IDS: LazyLock<Vec<u8>> = LazyLock::new(|| {
    (0..=u8::MAX)
        .filter(|id| StacksMessageID::consensus_deserialize(&mut &[*id][..]).is_ok())
        .collect()
});

fn arb_bytes<const N: usize>() -> impl Strategy<Value = [u8; N]> {
    prop::collection::vec(any::<u8>(), N).prop_map(|bytes| bytes.try_into().unwrap())
}

fn arb_consensus_hash() -> impl Strategy<Value = ConsensusHash> {
    arb_bytes::<20>().prop_map(ConsensusHash)
}

fn arb_burn_header_hash() -> impl Strategy<Value = BurnchainHeaderHash> {
    arb_bytes::<32>().prop_map(BurnchainHeaderHash)
}

fn arb_peer_address() -> impl Strategy<Value = PeerAddress> {
    arb_bytes::<16>().prop_map(PeerAddress)
}

fn arb_signature() -> impl Strategy<Value = MessageSignature> {
    arb_bytes::<65>().prop_map(MessageSignature)
}

fn arb_neighbor_address() -> impl Strategy<Value = NeighborAddress> {
    (arb_peer_address(), any::<u16>(), arb_bytes::<20>()).prop_map(|(addrbytes, port, hash)| {
        NeighborAddress {
            addrbytes,
            port,
            public_key_hash: Hash160(hash),
        }
    })
}

fn arb_data_url() -> impl Strategy<Value = UrlString> {
    prop_oneof![
        Just(String::new()),
        (any::<[u8; 4]>(), 1..=u16::MAX)
            .prop_map(|([a, b, c, d], port)| format!("http://{a}.{b}.{c}.{d}:{port}")),
        "[a-z]{1,20}(\\.[a-z]{1,10}){0,3}".prop_map(|host| format!("https://{host}")),
    ]
    .prop_map(|url| UrlString::try_from(url).unwrap())
}

fn arb_handshake() -> impl Strategy<Value = HandshakeData> {
    (
        arb_peer_address(),
        1..=u16::MAX,
        any::<u16>(),
        arb_bytes::<33>(),
        any::<u64>(),
        arb_data_url(),
    )
        .prop_map(
            |(addrbytes, port, services, key, expire_block_height, data_url)| HandshakeData {
                addrbytes,
                port,
                services,
                node_public_key: StacksPublicKeyBuffer(key),
                expire_block_height,
                data_url,
            },
        )
}

fn arb_handshake_accept() -> impl Strategy<Value = HandshakeAcceptData> {
    (arb_handshake(), any::<u32>()).prop_map(|(handshake, heartbeat_interval)| {
        HandshakeAcceptData {
            handshake,
            heartbeat_interval,
        }
    })
}

fn arb_contract_id() -> impl Strategy<Value = QualifiedContractIdentifier> {
    (0..32u8, arb_bytes::<20>(), "[a-zA-Z][a-zA-Z0-9_-]{0,39}").prop_map(|(version, hash, name)| {
        QualifiedContractIdentifier::new(
            StacksAddress::new(version, Hash160(hash)).unwrap().into(),
            ContractName::try_from(name).unwrap(),
        )
    })
}

fn arb_chunk() -> impl Strategy<Value = StackerDBChunkData> {
    (
        any::<u32>(),
        any::<u32>(),
        arb_signature(),
        prop::collection::vec(any::<u8>(), 0..512),
    )
        .prop_map(|(slot_id, slot_version, sig, data)| StackerDBChunkData {
            slot_id,
            slot_version,
            sig,
            data,
        })
}

/// A bit length in `1..=max_bitlen`, and the bitvec bytes that go with it
fn arb_bitvec(max_bitlen: u16) -> impl Strategy<Value = (u16, Vec<u8>)> {
    (1..=max_bitlen).prop_flat_map(|bitlen| {
        let num_bytes = usize::from(bitlen.div_ceil(8));
        (
            Just(bitlen),
            prop::collection::vec(any::<u8>(), num_bytes..=num_bytes),
        )
    })
}

fn arb_payload() -> impl Strategy<Value = StacksMessageType> {
    let max_pox_bitlen = u16::try_from(GETPOXINV_MAX_BITLEN).unwrap();
    prop_oneof![
        arb_handshake().prop_map(StacksMessageType::Handshake),
        arb_handshake_accept().prop_map(StacksMessageType::HandshakeAccept),
        Just(StacksMessageType::HandshakeReject),
        Just(StacksMessageType::GetNeighbors),
        prop::collection::vec(arb_neighbor_address(), 0..=MAX_NEIGHBORS_DATA_LEN as usize)
            .prop_map(|neighbors| StacksMessageType::Neighbors(NeighborsData { neighbors })),
        (arb_consensus_hash(), 1..=u16::MAX).prop_map(|(consensus_hash, num_blocks)| {
            StacksMessageType::GetBlocksInv(GetBlocksInv {
                consensus_hash,
                num_blocks,
            })
        }),
        (arb_bitvec(u16::MAX), any::<u8>()).prop_map(|((bitlen, block_bitvec), salt)| {
            let microblocks_bitvec = block_bitvec.iter().map(|b| b ^ salt).collect();
            StacksMessageType::BlocksInv(BlocksInvData {
                bitlen,
                block_bitvec,
                microblocks_bitvec,
            })
        }),
        (arb_consensus_hash(), 1..=max_pox_bitlen).prop_map(|(consensus_hash, num_cycles)| {
            StacksMessageType::GetPoxInv(GetPoxInv {
                consensus_hash,
                num_cycles,
            })
        }),
        arb_bitvec(max_pox_bitlen).prop_map(|(bitlen, pox_bitvec)| {
            StacksMessageType::PoxInv(PoxInvData { bitlen, pox_bitvec })
        }),
        prop::collection::vec(
            (arb_consensus_hash(), arb_burn_header_hash()),
            0..=BLOCKS_AVAILABLE_MAX_LEN as usize
        )
        .prop_map(|available| {
            StacksMessageType::BlocksAvailable(BlocksAvailableData { available })
        }),
        prop::collection::vec(
            (arb_consensus_hash(), arb_burn_header_hash()),
            0..=BLOCKS_AVAILABLE_MAX_LEN as usize
        )
        .prop_map(|available| {
            StacksMessageType::MicroblocksAvailable(BlocksAvailableData { available })
        }),
        prop::collection::vec(
            (arb_consensus_hash(), select(BLOCKS.clone())),
            0..=(BLOCKS_PUSHED_MAX as usize).min(4)
        )
        .prop_map(|blocks| {
            StacksMessageType::Blocks(BlocksData {
                blocks: blocks
                    .into_iter()
                    .map(|(ch, block)| BlocksDatum(ch, block))
                    .collect(),
            })
        }),
        (
            arb_bytes::<32>(),
            prop::collection::vec(select(MICROBLOCKS.clone()), 0..4)
        )
            .prop_map(|(anchor, microblocks)| {
                StacksMessageType::Microblocks(MicroblocksData {
                    index_anchor_block: StacksBlockId(anchor),
                    microblocks,
                })
            }),
        select(TRANSACTIONS.clone()).prop_map(StacksMessageType::Transaction),
        any::<u32>().prop_map(|error_code| StacksMessageType::Nack(NackData { error_code })),
        any::<u32>().prop_map(|nonce| StacksMessageType::Ping(PingData { nonce })),
        any::<u32>().prop_map(|nonce| StacksMessageType::Pong(PongData { nonce })),
        any::<u32>().prop_map(StacksMessageType::NatPunchRequest),
        (arb_peer_address(), any::<u16>(), any::<u32>()).prop_map(|(addrbytes, port, nonce)| {
            StacksMessageType::NatPunchReply(NatPunchData {
                addrbytes,
                port,
                nonce,
            })
        }),
        (
            arb_handshake_accept(),
            arb_consensus_hash(),
            prop::collection::vec(arb_contract_id(), 0..8)
        )
            .prop_map(|(accept, rc_consensus_hash, smart_contracts)| {
                StacksMessageType::StackerDBHandshakeAccept(
                    accept,
                    StackerDBHandshakeData {
                        rc_consensus_hash,
                        smart_contracts,
                    },
                )
            }),
        (arb_contract_id(), arb_consensus_hash()).prop_map(|(contract_id, rc_consensus_hash)| {
            StacksMessageType::StackerDBGetChunkInv(StackerDBGetChunkInvData {
                contract_id,
                rc_consensus_hash,
            })
        }),
        (
            prop::collection::vec(any::<u32>(), 0..=(STACKERDB_INV_MAX as usize).min(256)),
            any::<u32>()
        )
            .prop_map(|(slot_versions, num_outbound_replicas)| {
                StacksMessageType::StackerDBChunkInv(StackerDBChunkInvData {
                    slot_versions,
                    num_outbound_replicas,
                })
            }),
        (
            arb_contract_id(),
            arb_consensus_hash(),
            any::<u32>(),
            any::<u32>()
        )
            .prop_map(|(contract_id, rc_consensus_hash, slot_id, slot_version)| {
                StacksMessageType::StackerDBGetChunk(StackerDBGetChunkData {
                    contract_id,
                    rc_consensus_hash,
                    slot_id,
                    slot_version,
                })
            }),
        arb_chunk().prop_map(StacksMessageType::StackerDBChunk),
        (arb_contract_id(), arb_consensus_hash(), arb_chunk()).prop_map(
            |(contract_id, rc_consensus_hash, chunk_data)| {
                StacksMessageType::StackerDBPushChunk(StackerDBPushChunkData {
                    contract_id,
                    rc_consensus_hash,
                    chunk_data,
                })
            }
        ),
        arb_consensus_hash().prop_map(|consensus_hash| {
            StacksMessageType::GetNakamotoInv(GetNakamotoInvData { consensus_hash })
        }),
        (1..=2100u16)
            .prop_flat_map(|len| prop::collection::vec(any::<bool>(), usize::from(len)))
            .prop_map(|bits| {
                StacksMessageType::NakamotoInv(NakamotoInvData {
                    tenures: BitVec::try_from(bits.as_slice()).unwrap(),
                })
            }),
        // a block can appear at most once in a push
        subsequence(
            NAKAMOTO_BLOCKS.clone(),
            0..=(NAKAMOTO_BLOCKS_PUSHED_MAX as usize).min(NAKAMOTO_BLOCKS.len())
        )
        .prop_map(|blocks| StacksMessageType::NakamotoBlocks(NakamotoBlocksData { blocks })),
    ]
}

/// A preamble whose `payload_len` is filled in by `arb_message()`
fn arb_preamble() -> impl Strategy<Value = Preamble> {
    (0..u64::MAX)
        .prop_flat_map(|stable_height| (Just(stable_height), stable_height + 1..=u64::MAX))
        .prop_flat_map(|(burn_stable_block_height, burn_block_height)| {
            (
                any::<u32>(),
                any::<u32>(),
                any::<u32>(),
                Just(burn_block_height),
                arb_burn_header_hash(),
                Just(burn_stable_block_height),
                arb_burn_header_hash(),
                any::<u32>(),
                arb_signature(),
            )
        })
        .prop_map(
            |(
                peer_version,
                network_id,
                seq,
                burn_block_height,
                burn_block_hash,
                burn_stable_block_height,
                burn_stable_block_hash,
                additional_data,
                signature,
            )| Preamble {
                peer_version,
                network_id,
                seq,
                burn_block_height,
                burn_block_hash,
                burn_stable_block_height,
                burn_stable_block_hash,
                additional_data,
                signature,
                payload_len: 0,
            },
        )
}

fn arb_message() -> impl Strategy<Value = StacksMessage> {
    (
        arb_preamble(),
        prop::collection::vec(
            (arb_neighbor_address(), any::<u32>()).prop_map(|(peer, seq)| RelayData { peer, seq }),
            0..=MAX_RELAYERS_LEN as usize,
        ),
        arb_payload(),
    )
        .prop_map(|(mut preamble, relayers, payload)| {
            let mut body = vec![];
            relayers.consensus_serialize(&mut body).unwrap();
            payload.consensus_serialize(&mut body).unwrap();
            preamble.payload_len = u32::try_from(body.len()).unwrap();
            StacksMessage {
                preamble,
                relayers,
                payload,
            }
        })
}

/// u32 values that tend to break length and count checks
fn arb_edge_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(0x7fff_ffff),
        Just(0x8000_0000),
        Just(u32::MAX - 1),
        Just(u32::MAX),
        Just(MAX_MESSAGE_LEN - 1),
        Just(MAX_MESSAGE_LEN),
        Just(MAX_PAYLOAD_LEN),
        Just(MAX_RELAYERS_LEN),
        Just(MAX_RELAYERS_LEN + 1),
        any::<u32>(),
    ]
}

/// One way to corrupt an encoded message
#[derive(Debug, Clone)]
enum Mutation {
    FlipBit(Index, u8),
    SetByte(Index, u8),
    /// Overwrite four bytes with a big-endian u32, which is how lengths and counts are encoded
    SetU32(Index, u32),
    /// Overwrite two bytes with a big-endian u16, which is how bit lengths are encoded
    SetU16(Index, u16),
    Insert(Index, Vec<u8>),
    Delete(Index, usize),
    Truncate(Index),
}

impl Mutation {
    fn apply(&self, bytes: &mut Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        match self {
            Mutation::FlipBit(at, bit) => {
                let i = at.index(bytes.len());
                bytes[i] ^= 1 << (bit % 8);
            }
            Mutation::SetByte(at, value) => {
                let i = at.index(bytes.len());
                bytes[i] = *value;
            }
            Mutation::SetU32(at, value) => Self::overwrite(bytes, at, &value.to_be_bytes()),
            Mutation::SetU16(at, value) => Self::overwrite(bytes, at, &value.to_be_bytes()),
            Mutation::Insert(at, inserted) => {
                let i = at.index(bytes.len() + 1);
                bytes.splice(i..i, inserted.iter().copied());
            }
            Mutation::Delete(at, len) => {
                let start = at.index(bytes.len());
                let end = start.saturating_add(*len).min(bytes.len());
                bytes.drain(start..end);
            }
            Mutation::Truncate(at) => bytes.truncate(at.index(bytes.len())),
        }
    }

    fn overwrite(bytes: &mut [u8], at: &Index, value: &[u8]) {
        let start = at.index(bytes.len());
        let end = (start + value.len()).min(bytes.len());
        bytes[start..end].copy_from_slice(&value[..end - start]);
    }
}

fn arb_mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<Index>(), any::<u8>()).prop_map(|(at, bit)| Mutation::FlipBit(at, bit)),
        (any::<Index>(), any::<u8>()).prop_map(|(at, value)| Mutation::SetByte(at, value)),
        (any::<Index>(), arb_edge_u32()).prop_map(|(at, value)| Mutation::SetU32(at, value)),
        (any::<Index>(), any::<u16>()).prop_map(|(at, value)| Mutation::SetU16(at, value)),
        (any::<Index>(), prop::collection::vec(any::<u8>(), 1..16))
            .prop_map(|(at, bytes)| Mutation::Insert(at, bytes)),
        (any::<Index>(), 1..16usize).prop_map(|(at, len)| Mutation::Delete(at, len)),
        any::<Index>().prop_map(Mutation::Truncate),
    ]
}

fn encode<T: StacksMessageCodec>(value: &T) -> Result<Vec<u8>, TestCaseError> {
    let mut bytes = vec![];
    value
        .consensus_serialize(&mut bytes)
        .map_err(|e| TestCaseError::fail(format!("failed to re-encode a decoded value: {e:?}")))?;
    Ok(bytes)
}

/// Decode `bytes` the two ways a message can be decoded, and check that whatever decodes can be
/// encoded and decoded again into the same message. Returns the message decoded by each way.
fn check_decode(
    bytes: &[u8],
) -> Result<(Option<StacksMessage>, Option<StacksMessage>), TestCaseError> {
    // as a whole message
    let mut cursor = Cursor::new(bytes);
    let whole = StacksMessage::consensus_deserialize(&mut cursor).ok();
    if let Some(message) = &whole {
        let reencoded = encode(message)?;
        let redecoded = StacksMessage::consensus_deserialize(&mut &reencoded[..]).ok();
        prop_assert_eq!(redecoded.as_ref(), Some(message));
    }

    // as the node does when it receives bytes: the preamble, then the payload it announces
    let mut protocol = StacksP2P::new();
    let Ok((preamble, preamble_len)) = protocol.read_preamble(bytes) else {
        return Ok((whole, None));
    };
    let body = &bytes[preamble_len..];
    let Ok((message, consumed)) = protocol.read_payload(&preamble, body) else {
        return Ok((whole, None));
    };
    prop_assert!(consumed <= usize::try_from(preamble.payload_len).unwrap());
    let mut reencoded = encode(&message.relayers)?;
    reencoded.extend(encode(&message.payload)?);
    let redecoded = StacksMessage::deserialize_body(&mut &reencoded[..]).ok();
    prop_assert_eq!(
        redecoded.as_ref(),
        Some(&(message.relayers.clone(), message.payload.clone()))
    );
    Ok((whole, Some(message)))
}

proptest! {
    /// Any message we can encode decodes back to itself, both ways
    #[test]
    fn prop_message_roundtrip(message in arb_message()) {
        let bytes = encode(&message)?;
        let (whole, received) = check_decode(&bytes)?;
        prop_assert_eq!(whole.as_ref(), Some(&message));
        prop_assert_eq!(received.as_ref(), Some(&message));
    }

    /// Corrupting a valid message never makes decoding panic, and anything that still decodes
    /// survives being encoded and decoded again
    #[test]
    fn prop_corrupted_message(
        message in arb_message(),
        mutations in prop::collection::vec(arb_mutation(), 1..8),
    ) {
        let mut bytes = encode(&message)?;
        for mutation in mutations.iter() {
            mutation.apply(&mut bytes);
        }
        check_decode(&bytes)?;
    }

    /// Arbitrary bytes where a preamble should be never make decoding panic.
    ///
    /// The preamble is the first thing decoded from a peer, and random bytes almost never form a
    /// valid one, so this exercises the preamble decoder's rejections. Random bytes behind a valid
    /// preamble are covered by `prop_arbitrary_payload`.
    #[test]
    fn prop_arbitrary_preamble(
        bytes in prop::collection::vec(any::<u8>(), 0..=2 * PREAMBLE_ENCODED_SIZE as usize),
    ) {
        check_decode(&bytes)?;
    }

    /// A valid preamble and no relayers, followed by a message ID and arbitrary bytes, never
    /// makes decoding panic. This sends random input into each message type's decoder. Most cases
    /// use a valid message ID, since an unknown one is rejected straight away.
    #[test]
    fn prop_arbitrary_payload(
        preamble in arb_preamble(),
        message_id in prop_oneof![9 => select(MESSAGE_IDS.clone()), 1 => any::<u8>()],
        rest in prop::collection::vec(any::<u8>(), 0..2048),
    ) {
        let mut body = vec![0u8; EMPTY_RELAYERS_LEN];
        body.push(message_id);
        body.extend(rest);
        let mut preamble = preamble;
        preamble.payload_len = u32::try_from(body.len()).unwrap();
        let mut bytes = encode(&preamble)?;
        bytes.extend(body);
        check_decode(&bytes)?;
    }
}
