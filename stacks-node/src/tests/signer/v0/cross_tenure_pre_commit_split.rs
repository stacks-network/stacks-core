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

use libsigner::v0::messages::RejectReason;
use stacks_signer::v0::tests::{
    PreCommitDeferral, TEST_IGNORE_ALL_BLOCK_PROPOSALS, TEST_REJECT_ALL_BLOCK_PROPOSAL,
    TEST_REJECT_ALL_BLOCK_PROPOSAL_REASON, TEST_SIGNERS_DEFER_PRE_COMMITS,
};
use stackslib::chainstate::stacks::TenureChangeCause;

use super::{
    verify_sortition_winner, wait_for_block_pre_commits_from_signers, wait_for_block_proposal,
    wait_for_block_rejections_from_signers, MultipleMinerTest,
};
use crate::tests::nakamoto_integrations::wait_for;
use crate::tests::neon_integrations::{get_chain_info, get_sortition_info, test_observer};

#[test]
#[ignore]
/// Test that a signer does not pre-commit two blocks at the same height in different tenures.
///
/// Test Setup:
/// The test spins up ten stacks signers, two miner Nakamoto nodes, and a corresponding bitcoind.
/// The pre-commit exclusivity timeout is set to 60 seconds.
///
/// Test Execution:
/// Miner 1 wins a tenure.
/// A bitcoin block with no sortition winner is mined, and miner 1 proposes tenure extend X at height N.
/// Signers 6-8 reject X. Signers 0-5 and 9 pre-commit X, but signer 9's pre-commits are deferred.
/// Miner 2 wins the next sortition and proposes its tenure start block Y at height N.
/// Signers 3-5 ignore Y.
/// The deferred pre-commits are delivered.
///
/// Test Assertion:
/// Signers 0-2 and 9 reject Y with NoSignerConsensus instead of pre-committing it.
/// X is mined at height N without another bitcoin block.
/// Miner 2 builds on X.
fn cross_tenure_pre_commit_split_resolves() {
    if env::var("BITCOIND_TEST") != Ok("1".into()) {
        return;
    }

    info!("------------------------- Test Setup -------------------------");
    let num_signers = 10;
    let mut miners = MultipleMinerTest::new_with_config_modifications(
        num_signers,
        0,
        |signer_config| {
            signer_config.pre_commit_exclusivity_timeout = Duration::from_secs(60);
        },
        |config| {
            config.miner.block_commit_delay = Duration::from_secs(0);
        },
        |config| {
            config.miner.block_commit_delay = Duration::from_secs(0);
            config.miner.block_rejection_timeout_steps = [(0, Duration::from_secs(30))].into();
        },
    );
    let (conf_1, _) = miners.get_node_configs();
    let (miner_pkh_1, miner_pkh_2) = miners.get_miner_public_key_hashes();
    let (miner_pk_1, miner_pk_2) = miners.get_miner_public_keys();
    let all_signers = miners.signer_test.signer_test_pks();
    let x_pre_committers: Vec<_> = all_signers[0..6]
        .iter()
        .chain([&all_signers[9]])
        .cloned()
        .collect();
    let y_holders: Vec<_> = all_signers[0..3]
        .iter()
        .chain([&all_signers[9]])
        .cloned()
        .collect();
    let y_ignorers = all_signers[3..6].to_vec();
    let x_rejecters = all_signers[6..9].to_vec();
    let late_signer = all_signers[9].clone();

    miners.pause_commits_miner_2();
    miners.boot_to_epoch_3();
    let sortdb = conf_1.get_burnchain().open_sortition_db(true).unwrap();

    info!("------------------------- Miner 1 Wins a Tenure -------------------------");
    miners.ensure_commit_miner_1(&sortdb);
    miners.pause_commits_miner_1();
    miners
        .mine_bitcoin_block_and_tenure_change_tx(&sortdb, TenureChangeCause::BlockFound, 60)
        .expect("Timed out starting miner 1's tenure");
    verify_sortition_winner(&sortdb, &miner_pkh_1);
    let height = get_chain_info(&conf_1).stacks_tip_height + 1;

    info!("------------------------- Miner 1 Proposes Tenure Extend X -------------------------");
    // The late signer's pre-commits reach the others late, and it hears none of theirs.
    let mut deferrals: Vec<_> = all_signers
        .iter()
        .filter(|pk| **pk != late_signer)
        .map(|receiver| PreCommitDeferral {
            receiver: receiver.clone(),
            sender: Some(late_signer.clone()),
            consensus_hash: None,
        })
        .collect();
    deferrals.push(PreCommitDeferral {
        receiver: late_signer.clone(),
        sender: None,
        consensus_hash: None,
    });
    TEST_SIGNERS_DEFER_PRE_COMMITS.set(deferrals);
    TEST_REJECT_ALL_BLOCK_PROPOSAL_REASON.set(RejectReason::InvalidTenureExtend);
    TEST_REJECT_ALL_BLOCK_PROPOSAL.set(x_rejecters.clone());

    miners
        .mine_bitcoin_blocks_and_confirm(&sortdb, 1, 60)
        .expect("Timed out mining the empty sortition");
    assert!(!get_sortition_info(&conf_1).was_sortition);
    let x = wait_for_block_proposal(60, height, &miner_pk_1)
        .expect("Timed out waiting for tenure extend X")
        .block;
    assert!(x.get_tenure_extend_tx_payload().is_some());
    let x_hash = x.header.signer_signature_hash();
    miners.ensure_commit_miner_2(&sortdb);

    wait_for_block_rejections_from_signers(60, &x_hash, &x_rejecters)
        .expect("Timed out waiting for rejections of X");
    wait_for_block_pre_commits_from_signers(60, &x_hash, &x_pre_committers)
        .expect("Timed out waiting for pre-commits of X");
    TEST_REJECT_ALL_BLOCK_PROPOSAL.set(vec![]);
    TEST_IGNORE_ALL_BLOCK_PROPOSALS.set(y_ignorers);

    info!("------------------------- Miner 2 Proposes Tenure Start Y -------------------------");
    miners
        .mine_bitcoin_blocks_and_confirm(&sortdb, 1, 60)
        .expect("Timed out mining miner 2's sortition");
    verify_sortition_winner(&sortdb, &miner_pkh_2);
    let burn_height = get_chain_info(&conf_1).burn_block_height;
    let y = wait_for_block_proposal(60, height, &miner_pk_2)
        .expect("Timed out waiting for tenure start Y")
        .block;
    assert_eq!(y.header.parent_block_id, x.header.parent_block_id);
    let y_hash = y.header.signer_signature_hash();

    wait_for_block_pre_commits_from_signers(60, &y_hash, &x_rejecters)
        .expect("Timed out waiting for pre-commits of Y");
    let rejections = wait_for_block_rejections_from_signers(60, &y_hash, &y_holders)
        .expect("Timed out waiting for X's pre-committers to reject Y");
    for rejection in rejections {
        assert_eq!(
            rejection.response_data.reject_reason,
            RejectReason::NoSignerConsensus
        );
    }

    info!("------------------------- Deliver Deferred Pre-Commits -------------------------");
    TEST_SIGNERS_DEFER_PRE_COMMITS.set(vec![]);
    let x_block_hash = format!("0x{x_hash}");
    wait_for(60, || {
        Ok(test_observer::get_blocks()
            .iter()
            .any(|block| block["block_hash"].as_str() == Some(x_block_hash.as_str())))
    })
    .expect("Timed out waiting for X to be mined");
    TEST_IGNORE_ALL_BLOCK_PROPOSALS.set(vec![]);

    info!("------------------------- Miner 2 Builds on X -------------------------");
    wait_for(
        60,
        || Ok(get_chain_info(&conf_1).stacks_tip_height > height),
    )
    .expect("Timed out waiting for miner 2 to build on X");
    assert_eq!(get_chain_info(&conf_1).burn_block_height, burn_height);
    miners.shutdown();
}
