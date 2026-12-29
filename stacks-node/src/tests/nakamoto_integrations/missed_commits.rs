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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::{env, slice, thread};

use clarity::vm::types::PrincipalData;
use stacks_common::util::get_epoch_time_secs;
use stacks_common::util::secp256k1::{Secp256k1PrivateKey, Secp256k1PublicKey};
use stackslib::burnchains::Txid;
use stackslib::chainstate::burn::operations::leader_block_commit::BURN_BLOCK_MINED_AT_MODULUS;
use stackslib::chainstate::burn::operations::LeaderBlockCommitOp;
use stackslib::chainstate::coordinator::comm::CoordinatorChannels;
use stackslib::chainstate::nakamoto::test_signers::TestSigners;
use stackslib::core::PEER_VERSION_TESTNET;

use super::{
    blind_signer, boot_to_epoch_3, naka_neon_integration_conf, next_block_and_mine_commit,
    setup_stacker, wait_for, wait_for_first_naka_block_commit,
};
use crate::burnchains::bitcoin::core_controller::BitcoinCoreController;
use crate::nakamoto_node::miner::{fault_injection_stall_miner, fault_injection_unstall_miner};
use crate::neon::Counters;
use crate::run_loop::boot_nakamoto;
use crate::tests::neon_integrations::{get_sortition_info_at_burn_height, wait_for_runloop};
use crate::tests::{gen_random_port, get_chain_info, to_addr};
use crate::{BitcoinRegtestController, Config};

/// A block-commit in the bitcoin mempool
struct PendingCommit {
    txid: Txid,
    /// The transaction that the first input spends
    spends: Txid,
    burn_parent_modulus: u8,
}

/// The `burn_parent_modulus` of a block-commit built on a burn tip at `burn_height`
fn burn_parent_modulus_at(burn_height: u64) -> u8 {
    u8::try_from(burn_height % BURN_BLOCK_MINED_AT_MODULUS).expect("Modulus fits in a u8")
}

/// A Nakamoto miner node for tests that fork the burnchain around a late block-commit.
///
/// A block-commit that lands one burn block late is recorded as a missed commit, which keeps the
/// miner's chain of commits intact across the block it missed. A miner needs enough linked
/// commits within the commit window to win a sortition, so whether the missed commit counts
/// decides the sortition of the miner's next commit. The tests compare the sortitions of this
/// node, which processes the orphaned burn blocks, against those of a follower that boots on the
/// final fork.
///
/// The miner only submits block-commits on request and does not produce Stacks blocks, so that
/// each burn block holds exactly the commits the test puts there.
struct LateCommitForkTest {
    naka_conf: Config,
    btc_regtest_controller: BitcoinRegtestController,
    /// Stops bitcoind when dropped
    _btcd_controller: BitcoinCoreController,
    counters: Counters,
    miner_pk: Secp256k1PublicKey,
    run_loop_stopper: Arc<AtomicBool>,
    coord_channel: Arc<Mutex<CoordinatorChannels>>,
    run_loop_thread: JoinHandle<()>,
}

impl LateCommitForkTest {
    /// Boot the miner node and mine tenures until the sortition `blocks_to_deciding_sortition`
    /// burn blocks past the burn tip links the miner's commits across the full commit window.
    /// On return, the miner's commit built on the burn tip is pending in the bitcoin mempool.
    fn boot(blocks_to_deciding_sortition: u64) -> Self {
        let (mut naka_conf, _miner_account) = naka_neon_integration_conf(None);

        let sender_signer_sk = Secp256k1PrivateKey::random();
        let sender_signer_addr = to_addr(&sender_signer_sk);
        let mut signers = TestSigners::new(vec![sender_signer_sk.clone()]);
        naka_conf.add_initial_balance(
            PrincipalData::from(sender_signer_addr.clone()).to_string(),
            100000,
        );
        let stacker_sk = setup_stacker(&mut naka_conf);

        let mut btcd_controller = BitcoinCoreController::from_stx_config(&naka_conf);
        btcd_controller
            .start_bitcoind()
            .expect("Failed starting bitcoind");
        let mut btc_regtest_controller = BitcoinRegtestController::new(naka_conf.clone(), None);
        btc_regtest_controller.bootstrap_chain(201);

        let mut run_loop = boot_nakamoto::BootRunLoop::new(naka_conf.clone()).unwrap();
        let run_loop_stopper = run_loop.get_termination_switch();
        let counters = run_loop.counters();
        let coord_channel = run_loop.coordinator_channels();

        let run_loop_thread = thread::Builder::new()
            .name("run_loop".into())
            .spawn(move || run_loop.start(None, 0))
            .unwrap();
        wait_for_runloop(&counters.blocks_processed);
        boot_to_epoch_3(
            &naka_conf,
            &counters.blocks_processed,
            slice::from_ref(&stacker_sk),
            &[sender_signer_sk],
            &mut Some(&mut signers),
            &mut btc_regtest_controller,
        );

        info!("Bootstrapped to Epoch-3.0 boundary, starting nakamoto miner");
        blind_signer(&naka_conf, &signers, &counters);
        wait_for_first_naka_block_commit(60, &counters.naka_submitted_commits);

        // A miner's commits are only linked across the commit window outside of the prepare
        // phase, and only if the epoch did not change within the window's length before the
        // sortition's parent.
        let burnchain = naka_conf.get_burnchain();
        let epochs = naka_conf.burnchain.epochs.clone().unwrap();
        let deciding_sortition_uses_full_window = |burn_tip_height: u64| {
            let deciding_height = burn_tip_height + blocks_to_deciding_sortition;
            let epoch_id = epochs.epoch_id_at_height(deciding_height).unwrap();
            let window = u64::from(epoch_id.mining_commitment_window());
            (deciding_height + 1 - window..=deciding_height)
                .all(|height| !burnchain.is_in_prepare_phase(height))
                && epochs.epoch_id_at_height(deciding_height - 1 - window) == Some(epoch_id)
        };
        while !deciding_sortition_uses_full_window(get_chain_info(&naka_conf).burn_block_height) {
            next_block_and_mine_commit(&btc_regtest_controller, 60, &naka_conf, &counters)
                .expect("Timed out waiting for the miner to mine a tenure and commit to it");
        }

        counters.skip_commit_op.set(true);
        fault_injection_stall_miner();

        let miner_pk = btc_regtest_controller
            .get_mining_pubkey()
            .as_deref()
            .map(Secp256k1PublicKey::from_hex)
            .unwrap()
            .unwrap();

        Self {
            naka_conf,
            btc_regtest_controller,
            _btcd_controller: btcd_controller,
            counters,
            miner_pk,
            run_loop_stopper,
            coord_channel,
            run_loop_thread,
        }
    }

    /// The burn height of the miner node's canonical burnchain tip
    fn burn_height(&self) -> u64 {
        get_chain_info(&self.naka_conf).burn_block_height
    }

    /// Whether `commit` is in a block of bitcoind's current fork
    fn is_confirmed(&self, commit: &PendingCommit) -> bool {
        self.btc_regtest_controller
            .is_transaction_confirmed(&commit.txid)
    }

    /// The miner's block-commit in the bitcoin mempool. The miner's only unconfirmed UTXO is the
    /// change output of that commit.
    fn pending_commit(&self) -> PendingCommit {
        let mut pending = None;
        wait_for(30, || {
            let unconfirmed: Vec<_> = self
                .btc_regtest_controller
                .get_all_utxos(&self.miner_pk)
                .into_iter()
                .filter(|utxo| utxo.confirmations == 0)
                .collect();
            let [utxo] = unconfirmed.as_slice() else {
                return Ok(false);
            };
            let txid = Txid::from_bitcoin_tx_hash(&utxo.txid);
            let tx = self.btc_regtest_controller.get_raw_transaction(&txid);
            let op_return = tx.output[0].script_pubkey.as_bytes();
            let data = LeaderBlockCommitOp::parse_data(&op_return[op_return.len() - 77..])
                .expect("The miner's unconfirmed transaction should be a block-commit");
            pending = Some(PendingCommit {
                txid,
                spends: Txid::from_bitcoin_tx_hash(&tx.input[0].previous_output.txid),
                burn_parent_modulus: data.burn_parent_modulus,
            });
            Ok(true)
        })
        .expect("Timed out waiting for exactly one unconfirmed miner UTXO");
        pending.unwrap()
    }

    /// Wait until the canonical burnchain fork of the node at `conf` has bitcoind's block at
    /// `burn_height`.
    fn wait_for_burn_block(&self, conf: &Config, burn_height: u64, timeout_secs: u64) {
        let burn_block_hash = self.btc_regtest_controller.get_block_hash(burn_height);
        wait_for(timeout_secs, || {
            Ok(get_sortition_info_at_burn_height(conf, burn_height)
                .is_some_and(|sortition| sortition.burn_block_hash == burn_block_hash))
        })
        .unwrap_or_else(|e| {
            panic!("Node did not process burn block {burn_block_hash} at height {burn_height}: {e}")
        });
    }

    /// Mine a burn block on top of the miner node's burn tip, with or without the transactions
    /// in the bitcoin mempool, and wait for the miner node to process it.
    fn mine_burn_block(&self, include_mempool: bool) {
        let burn_height = self.burn_height() + 1;
        if include_mempool {
            self.btc_regtest_controller.build_next_block(1);
        } else {
            self.btc_regtest_controller.build_empty_block();
        }
        self.wait_for_burn_block(&self.naka_conf, burn_height, 60);
    }

    /// Orphan the miner node's burn tip by replacing it in bitcoind. The orphaned block's
    /// transactions return to the bitcoin mempool, and the replacement block is mined with or
    /// without the mempool's transactions. The miner node only follows the new fork once it is
    /// longer than the orphaned one.
    fn replace_burn_tip(&self, include_mempool: bool) {
        let burn_height = self.burn_height();
        let orphaned = get_sortition_info_at_burn_height(&self.naka_conf, burn_height).unwrap();
        assert_eq!(
            orphaned.burn_block_hash,
            self.btc_regtest_controller.get_block_hash(burn_height),
            "The miner node should have processed the burn block to orphan"
        );
        self.btc_regtest_controller
            .invalidate_block(&orphaned.burn_block_hash);
        // A block that bitcoind mines within the same second from the same transactions would be
        // the invalidated block again.
        wait_for(10, || {
            Ok(get_epoch_time_secs() > orphaned.burn_header_timestamp)
        })
        .expect("Timed out waiting for the clock to pass the orphaned block's timestamp");
        if include_mempool {
            self.btc_regtest_controller.build_next_block(1);
        } else {
            self.btc_regtest_controller.build_empty_block();
        }
        assert_ne!(
            self.btc_regtest_controller.get_block_hash(burn_height),
            orphaned.burn_block_hash,
            "The burn block at height {burn_height} should be replaced"
        );
    }

    /// Make the miner's pending commit, which is built on the burn tip, miss the next burn block
    /// and land in the one after that.
    fn land_pending_commit_late(&self) -> PendingCommit {
        let commit = self.pending_commit();
        assert_eq!(
            commit.burn_parent_modulus,
            burn_parent_modulus_at(self.burn_height()),
            "The pending commit should be built on the burn tip"
        );

        self.mine_burn_block(false);
        assert!(
            !self.is_confirmed(&commit),
            "The commit should not land in the burn block it was built for"
        );

        self.mine_burn_block(true);
        assert!(
            self.is_confirmed(&commit),
            "The commit should land one burn block late"
        );
        commit
    }

    /// Have the miner submit a commit built on its burn tip. It must spend `previous`.
    fn submit_commit_spending(&self, previous: &PendingCommit) -> PendingCommit {
        let burn_height = self.burn_height();
        self.counters.skip_commit_op.set(false);
        wait_for(30, || {
            Ok(self.counters.naka_submitted_commit_last_burn_height.get() >= burn_height)
        })
        .expect("Timed out waiting for the miner to commit on its burn tip");
        self.counters.skip_commit_op.set(true);

        let commit = self.pending_commit();
        assert_eq!(
            commit.burn_parent_modulus,
            burn_parent_modulus_at(burn_height),
            "The miner's next commit should be built on burn height {burn_height}"
        );
        assert_eq!(
            commit.spends, previous.txid,
            "The miner's next commit should spend its previous commit"
        );
        commit
    }

    /// Boot a follower, which only ever sees bitcoind's current fork, and check that the miner
    /// node reports the same sortitions as the follower from `first_height` to `deciding_height`,
    /// and that the follower's sortition at `deciding_height` has a winner or not as given by
    /// `expect_winner`. Shuts both nodes down.
    fn check_against_new_follower(
        self,
        first_height: u64,
        deciding_height: u64,
        expect_winner: bool,
    ) {
        let mut follower_conf = self.naka_conf.clone();
        follower_conf.events_observers.clear();
        follower_conf.node.working_dir = format!("{}-follower", &self.naka_conf.node.working_dir);
        follower_conf.node.seed = vec![0x01; 32];
        follower_conf.node.local_peer_seed = vec![0x02; 32];
        follower_conf.node.miner = false;

        let rpc_port = gen_random_port();
        let p2p_port = gen_random_port();

        let localhost = "127.0.0.1";
        follower_conf.node.rpc_bind = format!("{localhost}:{rpc_port}");
        follower_conf.node.p2p_bind = format!("{localhost}:{p2p_port}");
        follower_conf.node.data_url = format!("http://{localhost}:{rpc_port}");
        follower_conf.node.p2p_address = format!("{localhost}:{p2p_port}");

        let node_info = get_chain_info(&self.naka_conf);
        follower_conf.node.add_bootstrap_node(
            &format!(
                "{}@{}",
                &node_info.node_public_key.unwrap(),
                self.naka_conf.node.p2p_bind
            ),
            self.naka_conf.burnchain.chain_id,
            PEER_VERSION_TESTNET,
        );

        let mut follower_run_loop = boot_nakamoto::BootRunLoop::new(follower_conf.clone()).unwrap();
        let follower_run_loop_stopper = follower_run_loop.get_termination_switch();
        let follower_coord_channel = follower_run_loop.coordinator_channels();
        let follower_thread = thread::Builder::new()
            .name("follower-thread".into())
            .spawn(move || follower_run_loop.start(None, 0))
            .unwrap();

        self.wait_for_burn_block(&follower_conf, deciding_height, 480);

        let follower_deciding_sortition =
            get_sortition_info_at_burn_height(&follower_conf, deciding_height).unwrap();
        assert_eq!(
            follower_deciding_sortition.was_sortition,
            expect_winner,
            "The follower's sortition at burn height {deciding_height} should {} a winner",
            if expect_winner { "have" } else { "not have" }
        );
        for burn_height in first_height..=deciding_height {
            assert_eq!(
                get_sortition_info_at_burn_height(&self.naka_conf, burn_height).unwrap(),
                get_sortition_info_at_burn_height(&follower_conf, burn_height).unwrap(),
                "The node that processed the orphaned burn block should agree with the follower \
                 on the sortition at burn height {burn_height}"
            );
        }

        fault_injection_unstall_miner();

        self.coord_channel
            .lock()
            .expect("Mutex poisoned")
            .stop_chains_coordinator();
        self.run_loop_stopper.store(false, Ordering::SeqCst);

        follower_coord_channel
            .lock()
            .expect("Mutex poisoned")
            .stop_chains_coordinator();
        follower_run_loop_stopper.store(false, Ordering::SeqCst);

        self.run_loop_thread.join().unwrap();
        follower_thread.join().unwrap();
    }
}

/// Land a block-commit one burn block late, at height `H + 1`, and then orphan that burn block.
/// Its replacement holds the late commit again or not, as given by
/// `replacement_includes_late_commit`.
///
/// The miner's next commit spends the late commit and lands at `H + 3`, so its only link to the
/// miner's earlier commits is the missed commit. It must win that sortition exactly if the late
/// commit is also a missed commit on the new fork, on the miner node as on a follower that never
/// sees the orphaned block.
fn orphan_burn_block_of_missed_commit(replacement_includes_late_commit: bool) {
    let blocks_to_deciding_sortition = 4;
    let test = LateCommitForkTest::boot(blocks_to_deciding_sortition);
    let intended_height = test.burn_height() + 1;
    let deciding_height = intended_height + 3;

    info!("------------------------- Commit lands late -------------------------");
    let late_commit = test.land_pending_commit_late();

    info!(
        "------------------------- Bitcoin fork orphans its burn block -------------------------"
    );
    test.replace_burn_tip(replacement_includes_late_commit);
    assert_eq!(
        test.is_confirmed(&late_commit),
        replacement_includes_late_commit,
        "The replacement burn block should hold the late commit exactly if the test asks for it"
    );
    // This makes the new fork the longer one. The late commit is confirmed after it either way,
    // so that the miner's next commit spends it instead of replacing it. If it only lands here,
    // it is two blocks late, which is too late to count as a missed commit.
    let include_mempool = true;
    test.mine_burn_block(include_mempool);
    assert!(
        test.is_confirmed(&late_commit),
        "The late commit should be confirmed on the new fork"
    );

    info!("------------------------- Miner commits on top of the late commit -------------------------");
    let next_commit = test.submit_commit_spending(&late_commit);
    test.mine_burn_block(include_mempool);
    assert!(
        test.is_confirmed(&next_commit),
        "The miner's next commit should land in the burn block it was built for"
    );
    assert_eq!(test.burn_height(), deciding_height);

    let expect_winner = replacement_includes_late_commit;
    test.check_against_new_follower(intended_height, deciding_height, expect_winner);
}

/// A missed commit in an orphaned burn block must not count on the fork that replaces the block
/// without it: a node that processed the orphaned block has to compute the same sortitions as a
/// node that never saw it.
#[test]
#[ignore]
fn orphaned_missed_commit_does_not_affect_sortition() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    let replacement_includes_late_commit = false;
    orphan_burn_block_of_missed_commit(replacement_includes_late_commit);
}

/// A missed commit in an orphaned burn block must still count if the block that replaces it holds
/// the same commit: a node that processed the orphaned block has to compute the same sortitions
/// as a node that never saw it.
#[test]
#[ignore]
fn missed_commit_mined_again_after_fork_affects_sortition() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    let replacement_includes_late_commit = true;
    orphan_burn_block_of_missed_commit(replacement_includes_late_commit);
}

/// A missed commit must still count after a bitcoin fork that orphans only burn blocks above the
/// one it landed in: a node that processed the orphaned block has to compute the same sortitions
/// as a node that never saw it.
///
/// The commit lands one burn block late, at height `H + 1`. The miner's next commit spends it and
/// lands at `H + 2`, so its only link to the miner's earlier commits is the missed commit. The
/// block at `H + 2` is then orphaned and replaced by a block that holds the same commit, which
/// must win that sortition.
#[test]
#[ignore]
fn missed_commit_below_fork_affects_sortition() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    let blocks_to_deciding_sortition = 3;
    let test = LateCommitForkTest::boot(blocks_to_deciding_sortition);
    let intended_height = test.burn_height() + 1;
    let deciding_height = intended_height + 2;

    info!("------------------------- Commit lands late -------------------------");
    let late_commit = test.land_pending_commit_late();

    info!("------------------------- Miner commits on top of the late commit -------------------------");
    let include_mempool = true;
    let next_commit = test.submit_commit_spending(&late_commit);
    test.mine_burn_block(include_mempool);
    assert!(
        test.is_confirmed(&next_commit),
        "The miner's next commit should land in the burn block it was built for"
    );
    assert_eq!(test.burn_height(), deciding_height);

    info!("------------------------- Bitcoin fork orphans the next commit's burn block -------------------------");
    test.replace_burn_tip(include_mempool);
    assert!(
        test.is_confirmed(&next_commit),
        "The replacement burn block should hold the miner's next commit"
    );
    // This makes the new fork the longer one.
    test.mine_burn_block(include_mempool);
    assert!(
        test.is_confirmed(&late_commit),
        "The late commit's burn block should not be orphaned"
    );

    let expect_winner = true;
    test.check_against_new_follower(intended_height, deciding_height, expect_winner);
}
