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
use std::env;
use std::time::Duration;

use libsigner::v0::messages::{BlockResponse, RejectReason, SignerMessage};
use libsigner::BlockProposal;
use stacks_signer::v0::tests::TEST_SIGNERS_IGNORE_PRE_COMMITS;
use stacks_signer::v0::SpawnedSigner;
use stackslib::chainstate::burn::ConsensusHash;
use stackslib::core::test_util::to_addr;
use stackslib::types::chainstate::StacksPublicKey;
use stackslib::util::hash::Sha512Trunc256Sum;
use stackslib::util::secp256k1::Secp256k1PrivateKey;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{fmt, EnvFilter};

use super::SignerTest;
use crate::nakamoto_node::miner::TEST_MINE_SKIP;
use crate::tests::nakamoto_integrations::wait_for;
use crate::tests::neon_integrations::{get_chain_info, test_observer};
use crate::tests::signer::v0::{
    get_stackerdb_signer_messages, wait_for_block_acceptance_from_signers,
    wait_for_block_global_acceptance_from_signers, wait_for_block_pre_commits_from_signers,
    wait_for_block_proposal, wait_for_block_pushed_by_miner_key,
    wait_for_block_rejections_from_signers, wait_for_state_machine_update_by_miner_tenure_id,
};

/// A chain in which block X of tenure A was validated and pre-committed by every signer but
/// signed by none, and tenure B has since become the active miner's tenure without mining.
struct ReproposalAcrossTenureChange {
    signer_test: SignerTest<SpawnedSigner>,
    miner_pk: StacksPublicKey,
    all_signers: Vec<StacksPublicKey>,
    tenure_a: ConsensusHash,
    tenure_b: ConsensusHash,
    /// The proposal of block X, as first sent
    proposal_x: BlockProposal,
    /// The height of block X
    target_height: u64,
}

/// Set up [`ReproposalAcrossTenureChange`].
///
/// Five signers, one miner Nakamoto node, bitcoind. `block_proposal_timeout` is raised as a
/// safety margin: were the idle new tenure treated as inactive, the signers would fall back
/// to the previous miner, and the block would be in the active tenure again.
/// `tenure_last_block_proposal_timeout` is raised so that the time a block of the previous
/// tenure has to complete, which counts from when block X is first proposed, cannot run out
/// during the setup on a slow machine. The tests then differ only in whether tenure B has a
/// signed block.
///
/// 1. Every signer ignores pre-commits. The miner proposes block X in tenure A; each signer
///    validates it and pre-commits, but none sees a threshold, so none signs.
/// 2. A bitcoin block starts tenure B. The miner is paused, so tenure B stays empty, and the
///    signers update their view of the active miner to tenure B.
///
/// On return the miner is still paused and pre-commits are still ignored.
fn setup_unsigned_block_across_tenure_change() -> ReproposalAcrossTenureChange {
    info!("------------------------- Test Setup -------------------------");
    let num_signers = 5;
    let timeout = Duration::from_secs(30);
    let sender_sk = Secp256k1PrivateKey::random();
    let sender_addr = to_addr(&sender_sk);
    let send_amt = 100;
    let send_fee = 180;
    let signer_test: SignerTest<SpawnedSigner> = SignerTest::new_with_config_modifications(
        num_signers,
        vec![(sender_addr, send_amt + send_fee)],
        |config| {
            config.block_proposal_timeout = Duration::from_secs(1800);
            config.tenure_last_block_proposal_timeout = Duration::from_secs(1800);
        },
        |_| {},
        None,
        None,
    );
    signer_test.boot_to_epoch_3();

    let conf = signer_test.running_nodes.conf.clone();
    let miner_sk = conf.miner.mining_key.clone().unwrap();
    let miner_pk = StacksPublicKey::from_private(&miner_sk);
    let all_signers = signer_test.signer_test_pks();

    info!("------------------------- Start Tenure A -------------------------");
    signer_test.mine_and_verify_confirmed_naka_block(timeout, num_signers, true);
    let info_before = get_chain_info(&conf);
    let tenure_a = info_before.pox_consensus.clone();
    let target_height = info_before.stacks_tip_height + 1;

    info!("------------------------- Propose X; Signers Validate but Cannot Sign -------------------------");
    // With every pre-commit dropped on receipt, each signer counts only its own, which is
    // below the threshold. X ends up validated and pre-committed by all, signed by none.
    TEST_SIGNERS_IGNORE_PRE_COMMITS.set(all_signers.clone());
    signer_test
        .submit_transfer_tx(&sender_sk, send_fee, send_amt)
        .expect("Failed to submit transfer tx");
    let proposal_x = wait_for_block_proposal(30, target_height, &miner_pk)
        .expect("Timed out waiting for the proposal of block X");
    let sighash_x = proposal_x.block.header.signer_signature_hash();
    assert_eq!(
        proposal_x.block.header.consensus_hash, tenure_a,
        "Block X must be in tenure A"
    );
    wait_for_block_pre_commits_from_signers(30, &sighash_x, &all_signers)
        .expect("Timed out waiting for every signer to pre-commit block X");
    assert_no_acceptance_of(&sighash_x, "before the tenure change");

    info!("------------------------- Start Tenure B, Leaving It Empty -------------------------");
    TEST_MINE_SKIP.set(true);
    signer_test.mine_bitcoin_block();
    let tenure_b = get_chain_info(&conf).pox_consensus;
    assert_ne!(
        tenure_a, tenure_b,
        "The bitcoin block must start a new tenure"
    );
    // The helper is satisfied by a threshold of the signers it is given, and the tests'
    // assertions are about every signer, so wait for each one separately.
    for signer in signer_test.signer_addresses_versions() {
        wait_for_state_machine_update_by_miner_tenure_id(30, &tenure_b, &[signer])
            .expect("Timed out waiting for every signer to follow tenure B");
    }
    assert_no_acceptance_of(&sighash_x, "after the tenure change");
    assert_eq!(
        get_chain_info(&conf).stacks_tip_height,
        info_before.stacks_tip_height,
        "Block X must not have been mined before it is proposed again"
    );

    ReproposalAcrossTenureChange {
        signer_test,
        miner_pk,
        all_signers,
        tenure_a,
        tenure_b,
        proposal_x,
        target_height,
    }
}

#[test]
#[ignore]
/// Verify that a block the signers validated but never signed is still signed when it is
/// proposed again after the active miner's tenure has changed, as long as the new tenure has
/// no signed block.
///
/// The last block of a tenure is routinely still being signed when the next tenure becomes
/// active. Until the next tenure has a signed block, it can still start from that block.
///
/// Test Setup: see [`setup_unsigned_block_across_tenure_change`].
///
/// Test Execution:
/// 1. Pre-commits are delivered again and X is proposed again, unchanged, while tenure B is
///    active and empty.
/// 2. The miner is resumed.
///
/// Test Assertion:
/// - The signers sign X, and the tip advances to X in tenure A.
/// - Tenure B then starts on top of X.
fn reproposed_block_is_signed_while_the_next_tenure_has_no_signed_block() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .init();

    let ReproposalAcrossTenureChange {
        signer_test,
        miner_pk,
        all_signers,
        tenure_a,
        tenure_b,
        proposal_x,
        target_height,
    } = setup_unsigned_block_across_tenure_change();
    let conf = signer_test.running_nodes.conf.clone();
    let timeout = Duration::from_secs(30);
    let sighash_x = proposal_x.block.header.signer_signature_hash();

    info!("------------------------- Propose X Again -------------------------";
        "signer_signature_hash" => %sighash_x,
    );
    TEST_SIGNERS_IGNORE_PRE_COMMITS.set(vec![]);
    test_observer::clear();
    signer_test.send_block_proposal(proposal_x.clone(), timeout);

    wait_for_block_global_acceptance_from_signers(30, &sighash_x, &all_signers)
        .expect("Timed out waiting for the signers to accept the re-proposed block X");
    wait_for(30, || {
        let info = get_chain_info(&conf);
        Ok(info.stacks_tip_height == target_height && info.stacks_tip_consensus_hash == tenure_a)
    })
    .expect("Timed out waiting for the tip to advance to block X");
    assert_eq!(
        get_chain_info(&conf).stacks_tip,
        proposal_x.block.header.block_hash(),
        "The block at X's height must be X"
    );

    info!("------------------------- Tenure B Starts on Top of X -------------------------");
    TEST_MINE_SKIP.set(false);
    let block_b = wait_for_block_pushed_by_miner_key(60, target_height + 1, &miner_pk)
        .expect("Timed out waiting for a block to be mined on top of X");
    assert_eq!(
        block_b.header.consensus_hash, tenure_b,
        "The block mined on top of X must be in tenure B"
    );
    assert_eq!(
        block_b.header.parent_block_id,
        proposal_x.block.block_id(),
        "Tenure B must start from X"
    );
    wait_for(30, || {
        let info = get_chain_info(&conf);
        Ok(info.stacks_tip_height > target_height && info.stacks_tip_consensus_hash == tenure_b)
    })
    .expect("Timed out waiting for the tip to advance into tenure B");

    signer_test.shutdown();
}

#[test]
#[ignore]
/// Verify that a block the signers validated but never signed is not signed when it is
/// proposed again after the next tenure has a signed block.
///
/// The signers check a block's tenure when they would sign it, so the block is answered as a
/// first proposal of it would be at that point: with `ConsensusHashMismatch`.
///
/// Test Setup: see [`setup_unsigned_block_across_tenure_change`].
///
/// Test Execution:
/// 1. Pre-commits are delivered again and the miner is resumed. Tenure B mines its first
///    block at X's height, and every signer signs it.
/// 2. X is proposed again, unchanged.
///
/// Test Assertion:
/// - Every signer rejects the re-proposed X with `ConsensusHashMismatch`, naming tenure A as
///   the block's tenure and tenure B as the active one.
/// - No signer pre-commits to or accepts X after the re-proposal, and the tip stays in tenure B.
fn reproposed_block_is_not_signed_after_the_next_tenure_has_a_signed_block() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .init();

    let ReproposalAcrossTenureChange {
        signer_test,
        miner_pk,
        all_signers,
        tenure_a,
        tenure_b,
        proposal_x,
        target_height,
    } = setup_unsigned_block_across_tenure_change();
    let conf = signer_test.running_nodes.conf.clone();
    let timeout = Duration::from_secs(30);
    let sighash_x = proposal_x.block.header.signer_signature_hash();

    info!("------------------------- Tenure B Starts at X's Height -------------------------");
    // From here every pre-commit is delivered. X is not proposed again yet, so the pre-commits
    // dropped earlier stay dropped and X stays unsigned.
    TEST_SIGNERS_IGNORE_PRE_COMMITS.set(vec![]);
    TEST_MINE_SKIP.set(false);
    let block_b = wait_for_block_pushed_by_miner_key(60, target_height, &miner_pk)
        .expect("Timed out waiting for a block to be mined at X's height");
    assert_eq!(
        block_b.header.consensus_hash, tenure_b,
        "The block mined at X's height must be in tenure B"
    );
    // Every signer has to hold a signature over tenure B's block before X comes back.
    wait_for_block_acceptance_from_signers(
        30,
        &block_b.header.signer_signature_hash(),
        &all_signers,
    )
    .expect("Timed out waiting for every signer to sign tenure B's first block");
    wait_for(30, || {
        let info = get_chain_info(&conf);
        Ok(info.stacks_tip_height >= target_height && info.stacks_tip_consensus_hash == tenure_b)
    })
    .expect("Timed out waiting for the tip to advance into tenure B");
    assert_no_acceptance_of(&sighash_x, "before the re-proposal");
    let info_before = get_chain_info(&conf);

    info!("------------------------- Propose X Again -------------------------";
        "signer_signature_hash" => %sighash_x,
    );
    // Clearing the observer drops the pre-commits from the setup, so that any seen below were
    // sent in answer to the re-proposal.
    test_observer::clear();
    signer_test.send_block_proposal(proposal_x.clone(), timeout);

    let rejections = wait_for_block_rejections_from_signers(30, &sighash_x, &all_signers)
        .expect("Timed out waiting for every signer to reject the re-proposed block X");
    for rejection in rejections {
        assert_eq!(
            rejection.response_data.reject_reason,
            RejectReason::ConsensusHashMismatch {
                expected: tenure_b.clone(),
                actual: tenure_a.clone(),
            },
            "The re-proposed block X must be rejected for being outside the active tenure"
        );
    }
    // Each signer answers a re-proposal with either a rejection or a pre-commit, and all of
    // them have answered, so there is nothing further to wait for.
    for (_chunk, message) in get_stackerdb_signer_messages() {
        if let SignerMessage::BlockPreCommit(hash) = message {
            assert_ne!(
                hash, sighash_x,
                "A signer pre-committed to block X after it was proposed again"
            );
        }
    }
    assert_no_acceptance_of(&sighash_x, "after the re-proposal");
    // The miner is still running and may extend tenure B in the meantime, so the tip is only
    // required to stay on tenure B's chain, not to stand still.
    let info_after = get_chain_info(&conf);
    assert_ne!(
        info_after.stacks_tip,
        proposal_x.block.header.block_hash(),
        "Block X must not become the tip on its re-proposal"
    );
    assert_eq!(
        info_after.stacks_tip_consensus_hash, tenure_b,
        "The tip must stay in tenure B on the re-proposal of block X"
    );
    assert!(
        info_after.stacks_tip_height >= info_before.stacks_tip_height,
        "The tip must not move back on the re-proposal of block X"
    );

    signer_test.shutdown();
}

/// Assert that no signer has sent an acceptance of the block, among the signer messages the
/// test observer currently holds.
fn assert_no_acceptance_of(signer_signature_hash: &Sha512Trunc256Sum, when: &str) {
    for (_chunk, message) in get_stackerdb_signer_messages() {
        if let SignerMessage::BlockResponse(BlockResponse::Accepted(accepted)) = message {
            assert_ne!(
                &accepted.signer_signature_hash, signer_signature_hash,
                "A signer accepted the block {when}"
            );
        }
    }
}
