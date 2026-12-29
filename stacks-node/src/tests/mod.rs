// Copyright (C) 2013-2020 Blockstack PBC, a public benefit corporation
// Copyright (C) 2020-2026 Stacks Open Internet Foundation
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
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, LazyLock, Mutex};

use neon_integrations::test_observer::EVENT_OBSERVER_PORT;
use rand::Rng;
use stacks_common::address::AddressHashMode;
use stacks_common::codec::StacksMessageCodec;
use stacks_common::types::chainstate::BlockHeaderHash;
use stacks_common::util::get_epoch_time_secs;
use stacks_common::util::hash::{hex_bytes, to_hex};
use stackslib::chainstate::burn::ConsensusHash;
use stackslib::chainstate::stacks::{
    StacksPrivateKey, StacksPublicKey, StacksTransaction, TransactionPayload,
};
#[cfg(any(test, feature = "testing"))]
use stackslib::core::test_util::{make_contract_publish, to_addr};
use stackslib::core::{StacksEpoch, StacksEpochExtension, StacksEpochId};

use super::neon_node::{BlockMinerThread, TipCandidate};
use super::Config;
use crate::tests::neon_integrations::{get_chain_info, next_block_and_wait};
use crate::BitcoinRegtestController;

mod atlas;
mod bitcoin;
mod epoch_205;
mod epoch_21;
mod epoch_22;
mod epoch_23;
mod epoch_24;
mod marf;
mod mem_abort;
pub mod nakamoto_integrations;
pub mod neon_integrations;
mod pox_5_integrations;
mod signer;
mod stackerdb;

pub const SK_1: &str = "a1289f6438855da7decf9b61b852c882c398cff1446b2a0f823538aa2ebef92e01";
pub const SK_2: &str = "4ce9a8f7539ea93753a36405b16e8b57e15a552430410709c2b6d65dca5c02e201";
pub const SK_3: &str = "cb95ddd0fe18ec57f4f3533b95ae564b3f1ae063dbf75b46334bd86245aef78501";

pub const ADDR_4: &str = "ST31DA6FTSJX2WGTZ69SFY11BH51NZMB0ZZ239N96";

/// The ports `gen_random_port()` draws from: non-privileged, and below the range from which
/// the kernel picks the local port of outgoing connections (32768-60999 by default on Linux),
/// so a connection opened by the test cannot already hold a port the test binds later.
const RANDOM_PORT_RANGE: Range<u16> = 1024..32768;

/// Starts with the ports that tests bind without calling `gen_random_port()`.
static USED_PORTS: LazyLock<Mutex<HashSet<u16>>> = LazyLock::new(|| {
    let mut set = HashSet::from([
        EVENT_OBSERVER_PORT,
        // bitcoind's default RPC and P2P ports
        8332,
        8333,
        // bitcoind's Tor listener, open even with `-listenonion=0`: the regtest default up
        // to v27, the P2P port + 1 from v28
        18445,
        8334,
    ]);
    // Signer endpoints start at 3000 and their metrics endpoints at 9000. The cross-version
    // tests restart signers 10000 ports above their endpoint.
    set.extend(3000..3100);
    set.extend(9000..9100);
    set.extend(13000..13100);
    Mutex::new(set)
});

/// Generate a random port number in [`RANDOM_PORT_RANGE`] and insert it into the USED_PORTS set.
/// Returns the generated port number.
pub fn gen_random_port() -> u16 {
    let mut rng = rand::thread_rng();
    loop {
        assert!(
            USED_PORTS.lock().unwrap().len() < RANDOM_PORT_RANGE.len(),
            "No more available ports"
        );
        let port = rng.gen_range(RANDOM_PORT_RANGE);
        if insert_new_port(port) {
            return port;
        }
    }
}

// Add a port to the USED_PORTS set. This is used to ensure that we don't try to bind to the same port in tests
// Returns true if the port was inserted, false if it was already in the set.
pub fn insert_new_port(port: u16) -> bool {
    let mut ports = USED_PORTS.lock().unwrap();
    ports.insert(port)
}

/// Generate a random port to start bitcoind with as its P2P port (`-port`). From v28, bitcoind
/// also opens its Tor listener on the next port, so that one is taken too. A port that
/// something else binds, like a proxy in front of bitcoind, only needs `gen_random_port()`.
pub fn gen_random_bitcoind_peer_port() -> u16 {
    loop {
        let port = gen_random_port();
        // The next port must be in the range too, or the kernel could hand it out.
        if RANDOM_PORT_RANGE.contains(&(port + 1)) && insert_new_port(port + 1) {
            return port;
        }
    }
}

#[test]
fn gen_random_port_avoids_fixed_and_kernel_assigned_ports() {
    // Linux picks the local port of outgoing connections from 32768 upward by default.
    assert!(RANDOM_PORT_RANGE.end <= 32768);

    let mut seen = USED_PORTS.lock().unwrap().clone();
    let burnchain = Config::default().burnchain;
    assert!(seen.contains(&burnchain.rpc_port));
    assert!(seen.contains(&burnchain.peer_port));

    for _ in 0..1000 {
        let port = gen_random_port();
        assert!(
            RANDOM_PORT_RANGE.contains(&port),
            "Port {port} is outside the random port range"
        );
        assert!(seen.insert(port), "Port {port} was already used");
    }
}

pub fn new_test_conf() -> Config {
    // secretKey: "b1cf9cee5083f421c84d7cb53be5edf2801c3c78d63d53917aee0bdc8bd160ee01",
    // publicKey: "03e2ed46873d0db820e8c6001aabc082d72b5b900b53b7a1b9714fe7bde3037b81",
    // stacksAddress: "ST2VHM28V9E5QCRD6C73215KAPSBKQGPWTEE5CMQT"
    let rpc_port = gen_random_port();
    let p2p_port = gen_random_port();

    let mut conf = Config::default();
    conf.connection_options = conf.connection_options.with_private_neighbors();
    conf.node.working_dir = format!(
        "/tmp/stacks-node-tests/integrations-neon/{}-{}",
        to_hex(format!("{rpc_port}{p2p_port}").as_bytes()),
        get_epoch_time_secs()
    );
    conf.node.seed =
        hex_bytes("0000000000000000000000000000000000000000000000000000000000000000").unwrap();
    conf.add_initial_balance(
        "ST2VHM28V9E5QCRD6C73215KAPSBKQGPWTEE5CMQT".to_string(),
        10000,
    );

    conf.burnchain.epochs = Some(StacksEpoch::unit_test_2_1_with_heights(0, 0, 0));
    conf.burnchain.wallet_name = Some("test-miner".to_string());

    let localhost = "127.0.0.1";
    conf.node.rpc_bind = format!("{localhost}:{rpc_port}");
    conf.node.p2p_bind = format!("{localhost}:{p2p_port}");
    conf.node.data_url = format!("http://{localhost}:{rpc_port}");
    conf.node.p2p_address = format!("{localhost}:{p2p_port}");
    conf
}

/// Deserializes the `StacksTransaction` objects from `blocks` and returns all those that
/// match `test_fn`.
pub fn select_transactions_where(
    blocks: &Vec<serde_json::Value>,
    test_fn: fn(&StacksTransaction) -> bool,
) -> Vec<StacksTransaction> {
    let mut result = vec![];
    for block in blocks {
        let transactions = block.get("transactions").unwrap().as_array().unwrap();
        for tx in transactions.iter() {
            let raw_tx = tx.get("raw_tx").unwrap().as_str().unwrap();
            let tx_bytes = hex_bytes(&raw_tx[2..]).unwrap();
            let parsed = StacksTransaction::consensus_deserialize(&mut &tx_bytes[..]).unwrap();
            if test_fn(&parsed) {
                result.push(parsed);
            }
        }
    }

    result
}

/// This function will call `next_block_and_wait` until the burnchain height underlying `BitcoinRegtestController`
/// reaches *exactly* `target_height`.
///
/// Returns `false` if `next_block_and_wait` times out.
pub fn run_until_burnchain_height(
    btc_regtest_controller: &mut BitcoinRegtestController,
    blocks_processed: &Arc<AtomicU64>,
    target_height: u64,
    conf: &Config,
) -> bool {
    let tip_info = get_chain_info(conf);
    let mut current_height = tip_info.burn_block_height;

    while current_height < target_height {
        eprintln!(
            "run_until_burnchain_height: Issuing block at {}, current_height burnchain height is ({current_height})",
            get_epoch_time_secs()
        );
        let next_result = next_block_and_wait(btc_regtest_controller, blocks_processed);
        if !next_result {
            return false;
        }
        let tip_info = get_chain_info(conf);
        current_height = tip_info.burn_block_height;
    }

    assert_eq!(current_height, target_height);
    true
}

#[test]
fn test_sort_and_populate_candidates() {
    let empty: Vec<TipCandidate> = vec![];
    assert_eq!(
        empty,
        BlockMinerThread::sort_and_populate_candidates(vec![])
    );
    let candidates = vec![
        TipCandidate {
            stacks_height: 1,
            consensus_hash: ConsensusHash([0x01; 20]),
            anchored_block_hash: BlockHeaderHash([0x01; 32]),
            parent_consensus_hash: ConsensusHash([0x00; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x00; 32]),
            burn_height: 100,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 2,
            consensus_hash: ConsensusHash([0x02; 20]),
            anchored_block_hash: BlockHeaderHash([0x02; 32]),
            parent_consensus_hash: ConsensusHash([0x01; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
            burn_height: 102,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 2,
            consensus_hash: ConsensusHash([0x12; 20]),
            anchored_block_hash: BlockHeaderHash([0x12; 32]),
            parent_consensus_hash: ConsensusHash([0x01; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
            burn_height: 101,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 2,
            consensus_hash: ConsensusHash([0x22; 20]),
            anchored_block_hash: BlockHeaderHash([0x22; 32]),
            parent_consensus_hash: ConsensusHash([0x01; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
            burn_height: 104,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 4,
            consensus_hash: ConsensusHash([0x04; 20]),
            anchored_block_hash: BlockHeaderHash([0x04; 32]),
            parent_consensus_hash: ConsensusHash([0x03; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x03; 32]),
            burn_height: 105,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 3,
            consensus_hash: ConsensusHash([0x03; 20]),
            anchored_block_hash: BlockHeaderHash([0x03; 32]),
            parent_consensus_hash: ConsensusHash([0x02; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x02; 32]),
            burn_height: 105,
            num_earlier_siblings: 0,
        },
    ];
    let sorted_candidates = BlockMinerThread::sort_and_populate_candidates(candidates);
    assert_eq!(
        sorted_candidates,
        vec![
            TipCandidate {
                stacks_height: 1,
                consensus_hash: ConsensusHash([0x01; 20]),
                anchored_block_hash: BlockHeaderHash([0x01; 32]),
                parent_consensus_hash: ConsensusHash([0x00; 20]),
                parent_anchored_block_hash: BlockHeaderHash([0x00; 32]),
                burn_height: 100,
                num_earlier_siblings: 0
            },
            TipCandidate {
                stacks_height: 2,
                consensus_hash: ConsensusHash([0x12; 20]),
                anchored_block_hash: BlockHeaderHash([0x12; 32]),
                parent_consensus_hash: ConsensusHash([0x01; 20]),
                parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
                burn_height: 101,
                num_earlier_siblings: 0
            },
            TipCandidate {
                stacks_height: 2,
                consensus_hash: ConsensusHash([0x02; 20]),
                anchored_block_hash: BlockHeaderHash([0x02; 32]),
                parent_consensus_hash: ConsensusHash([0x01; 20]),
                parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
                burn_height: 102,
                num_earlier_siblings: 1
            },
            TipCandidate {
                stacks_height: 2,
                consensus_hash: ConsensusHash([0x22; 20]),
                anchored_block_hash: BlockHeaderHash([0x22; 32]),
                parent_consensus_hash: ConsensusHash([0x01; 20]),
                parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
                burn_height: 104,
                num_earlier_siblings: 2
            },
            TipCandidate {
                stacks_height: 3,
                consensus_hash: ConsensusHash([0x03; 20]),
                anchored_block_hash: BlockHeaderHash([0x03; 32]),
                parent_consensus_hash: ConsensusHash([0x02; 20]),
                parent_anchored_block_hash: BlockHeaderHash([0x02; 32]),
                burn_height: 105,
                num_earlier_siblings: 0
            },
            TipCandidate {
                stacks_height: 4,
                consensus_hash: ConsensusHash([0x04; 20]),
                anchored_block_hash: BlockHeaderHash([0x04; 32]),
                parent_consensus_hash: ConsensusHash([0x03; 20]),
                parent_anchored_block_hash: BlockHeaderHash([0x03; 32]),
                burn_height: 105,
                num_earlier_siblings: 0
            }
        ]
    );
}

#[test]
fn test_inner_pick_best_tip() {
    // chain structure as folows:
    //
    // Bitcoin chain
    // 100  101  102  103  104  105  106
    //  |    |    |         |    |    |
    // Stacks chain         |    |    |
    //  1 <- 2    |         |.-- 3 <- 4
    //    \       |         /
    //     *----- 2 <------*|
    //      \               |
    //       *--------------2
    //
    // If there are no previous best-tips, then:
    // At Bitcoin height 105, the best tip is (4,105)
    // At Bitcoin height 104, the best tip is (3,104)
    // At Bitcoin height 103, the best tip is (2,101)
    // At Bitcoin height 102, the best tip is (2,101)
    // At Bitcoin height 101, the best tip is (2,101)
    // At Bitcoin height 100, the best tip is (1,100)
    //
    let candidates = vec![
        TipCandidate {
            stacks_height: 1,
            consensus_hash: ConsensusHash([0x01; 20]),
            anchored_block_hash: BlockHeaderHash([0x01; 32]),
            parent_consensus_hash: ConsensusHash([0x00; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x00; 32]),
            burn_height: 100,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 2,
            consensus_hash: ConsensusHash([0x02; 20]),
            anchored_block_hash: BlockHeaderHash([0x02; 32]),
            parent_consensus_hash: ConsensusHash([0x01; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
            burn_height: 102,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 2,
            consensus_hash: ConsensusHash([0x12; 20]),
            anchored_block_hash: BlockHeaderHash([0x12; 32]),
            parent_consensus_hash: ConsensusHash([0x01; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
            burn_height: 101,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 2,
            consensus_hash: ConsensusHash([0x22; 20]),
            anchored_block_hash: BlockHeaderHash([0x22; 32]),
            parent_consensus_hash: ConsensusHash([0x01; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x01; 32]),
            burn_height: 104,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 4,
            consensus_hash: ConsensusHash([0x04; 20]),
            anchored_block_hash: BlockHeaderHash([0x04; 32]),
            parent_consensus_hash: ConsensusHash([0x03; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x03; 32]),
            burn_height: 106,
            num_earlier_siblings: 0,
        },
        TipCandidate {
            stacks_height: 3,
            consensus_hash: ConsensusHash([0x03; 20]),
            anchored_block_hash: BlockHeaderHash([0x03; 32]),
            parent_consensus_hash: ConsensusHash([0x02; 20]),
            parent_anchored_block_hash: BlockHeaderHash([0x02; 32]),
            burn_height: 105,
            num_earlier_siblings: 0,
        },
    ];

    let sorted_candidates = BlockMinerThread::sort_and_populate_candidates(candidates);
    assert_eq!(
        None,
        BlockMinerThread::inner_pick_best_tip(vec![], HashMap::new())
    );
    assert_eq!(
        Some(sorted_candidates[5].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates.clone(), HashMap::new())
    );
    assert_eq!(
        Some(sorted_candidates[0].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..1].to_vec(), HashMap::new())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..2].to_vec(), HashMap::new())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..3].to_vec(), HashMap::new())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..4].to_vec(), HashMap::new())
    );
    assert_eq!(
        Some(sorted_candidates[4].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..5].to_vec(), HashMap::new())
    );

    // suppose now that we previously picked (2,104) as the best-tip.
    // No other tips at Stacks height 2 will be accepted, nor will those at heights 3 and 4 (since
    // they descend from the wrong height-2 block).
    let mut best_tips = HashMap::new();
    best_tips.insert(2, sorted_candidates[3].clone());

    assert_eq!(
        Some(sorted_candidates[3].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates.clone(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[0].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..1].to_vec(), best_tips.clone())
    );
    assert_eq!(
        None,
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..2].to_vec(), best_tips.clone())
    );
    assert_eq!(
        None,
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..3].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[3].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..4].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[3].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..5].to_vec(), best_tips.clone())
    );

    // now suppose that we previously picked (2,102) as the best-tip.
    // Conflicting blocks are (2,101) and (2,104)
    let mut best_tips = HashMap::new();
    best_tips.insert(2, sorted_candidates[2].clone());

    assert_eq!(
        Some(sorted_candidates[5].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates.clone(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[0].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..1].to_vec(), best_tips.clone())
    );
    assert_eq!(
        None,
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..2].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[2].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..3].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[2].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..4].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[4].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..5].to_vec(), best_tips.clone())
    );

    // now suppose that we previously picked both (2,101) and (3,105) as the best-tips.
    // these best-tips are in conflict, but that shouldn't prohibit us from choosing (4,106) as the
    // best tip even though it doesn't confirm (2,101).  However, it would mean that (2,102) and
    // (2,104) are in conflict.
    let mut best_tips = HashMap::new();
    best_tips.insert(2, sorted_candidates[1].clone());
    best_tips.insert(3, sorted_candidates[4].clone());

    assert_eq!(
        Some(sorted_candidates[5].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates.clone(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[0].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..1].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..2].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..3].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..4].to_vec(), best_tips.clone())
    );
    assert_eq!(
        Some(sorted_candidates[1].clone()),
        BlockMinerThread::inner_pick_best_tip(sorted_candidates[0..5].to_vec(), best_tips.clone())
    );
}
