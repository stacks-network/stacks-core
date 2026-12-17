// Copyright (C) 2024-2026 Stacks Open Internet Foundation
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

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use blockstack_lib::chainstate::nakamoto::{NakamotoBlock, NakamotoBlockHeader};
use blockstack_lib::chainstate::stacks::{
    CoinbasePayload, SinglesigHashMode, SinglesigSpendingCondition, StacksTransaction,
    TenureChangeCause, TenureChangePayload, TransactionAnchorMode, TransactionAuth,
    TransactionPayload, TransactionPostConditionMode, TransactionPublicKeyEncoding,
    TransactionSpendingCondition, TransactionVersion,
};
use blockstack_lib::net::api::get_tenures_fork_info::TenureForkingInfo;
use clarity::types::chainstate::{BurnchainHeaderHash, SortitionId, StacksAddress};
use clarity::types::PrivateKey;
use clarity::util::vrf::VRFProof;
use libsigner::v0::messages::RejectReason;
use libsigner::v0::signer_state::{GlobalStateEvaluator, MinerState, SignerStateMachine};
use libsigner::{BlockProposal, BlockProposalData};
use stacks_common::bitvec::BitVec;
use stacks_common::consts::CHAIN_ID_TESTNET;
use stacks_common::types::chainstate::{
    ConsensusHash, StacksBlockId, StacksPrivateKey, StacksPublicKey, TrieHash,
};
use stacks_common::util::get_epoch_time_secs;
use stacks_common::util::hash::{Hash160, Sha512Trunc256Sum};
use stacks_common::util::secp256k1::MessageSignature;
use stacks_common::{function_name, info};

use crate::chainstate::tests::make_parent_header_meta;
use crate::chainstate::v2::{GlobalStateView, SortitionState};
use crate::chainstate::{ProposalEvalConfig, SelfAsTip, SignerChainstateError, SortitionData};
use crate::client::tests::MockServerClient;
use crate::client::StacksClient;
use crate::signerdb::tests::tmp_db_path;
use crate::signerdb::{BlockInfo, SignerDb};

fn setup_test_environment(
    fn_name: &str,
) -> (
    StacksClient,
    SignerDb,
    StacksPrivateKey,
    NakamotoBlock,
    SortitionState,
    SortitionState,
    GlobalStateView,
) {
    let block_sk = StacksPrivateKey::from_seed(&[0, 1]);
    let block_pk = StacksPublicKey::from_private(&block_sk);
    let block_pkh = Hash160::from_node_public_key(&block_pk);

    let data = SortitionData {
        miner_pkh: block_pkh.clone(),
        miner_pubkey: None,
        prior_sortition: ConsensusHash([0; 20]),
        parent_tenure_id: ConsensusHash([0; 20]),
        consensus_hash: ConsensusHash([1; 20]),
        burn_header_timestamp: 2,
        burn_block_hash: BurnchainHeaderHash([1; 32]),
    };
    let cur_sortition = SortitionState { data };

    let data = SortitionData {
        miner_pkh: block_pkh.clone(),
        miner_pubkey: None,
        prior_sortition: ConsensusHash([128; 20]),
        parent_tenure_id: ConsensusHash([128; 20]),
        consensus_hash: ConsensusHash([0; 20]),
        burn_header_timestamp: 1,
        burn_block_hash: BurnchainHeaderHash([0; 32]),
    };
    let last_sortition = SortitionState { data };
    let config = ProposalEvalConfig {
        first_proposal_burn_block_timing: Duration::from_secs(30),
        block_proposal_timeout: Duration::from_secs(5),
        tenure_last_block_proposal_timeout: Duration::from_secs(30),
        pre_commit_exclusivity_timeout: Duration::ZERO,
        tenure_idle_timeout: Duration::from_secs(300),
        tenure_idle_timeout_buffer: Duration::from_secs(2),
        reorg_attempts_activity_timeout: Duration::from_secs(3),
        proposal_wait_for_parent_time: Duration::from_secs(0),
        read_count_idle_timeout: Duration::from_secs(12000),
    };

    let stacks_client = StacksClient::new(
        &StacksPrivateKey::random(),
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 10000).to_string(),
        "FOO".into(),
        false,
        CHAIN_ID_TESTNET,
    );

    let signer_db_dir = "/tmp/stacks-node-tests/signer-units/";
    let signer_db_path = format!("{signer_db_dir}/{fn_name}.{}.sqlite", get_epoch_time_secs());
    fs::create_dir_all(signer_db_dir).unwrap();
    let signer_db = SignerDb::new(signer_db_path).unwrap();

    let mut block = NakamotoBlock::new(
        NakamotoBlockHeader {
            version: 1,
            chain_length: 10,
            burn_spent: 10,
            consensus_hash: ConsensusHash([15; 20]),
            parent_block_id: StacksBlockId([0; 32]),
            tx_merkle_root: Sha512Trunc256Sum([0; 32]),
            state_index_root: TrieHash([0; 32]),
            timestamp: 3,
            miner_signature: MessageSignature::empty(),
            signer_signature: vec![],
            pox_treatment: BitVec::ones(1).unwrap(),
            problematic_txs: vec![],
        },
        vec![],
    );

    block.header.miner_signature = block_sk
        .sign(block.header.miner_signature_hash().as_bytes())
        .unwrap();

    let signer_state = SignerStateMachine {
        burn_block: cur_sortition.data.consensus_hash.clone(),
        burn_block_height: 1,
        current_miner: MinerState::ActiveMiner {
            current_miner_pkh: cur_sortition.data.miner_pkh.clone(),
            tenure_id: cur_sortition.data.consensus_hash.clone(),
            parent_tenure_id: cur_sortition.data.parent_tenure_id.clone(),
            parent_tenure_last_block: StacksBlockId([0u8; 32]),
            parent_tenure_last_block_height: 1,
        },
        active_signer_protocol_version: 0,
    };

    let sortitions_view = GlobalStateView {
        signer_state,
        config,
    };

    (
        stacks_client,
        signer_db,
        block_sk,
        block,
        cur_sortition,
        last_sortition,
        sortitions_view,
    )
}

#[test]
fn check_proposal_units() {
    let (
        stacks_client,
        mut signer_db,
        miner_sk,
        mut block,
        current_sortition,
        _,
        mut sortitions_view,
    ) = setup_test_environment(function_name!());
    assert!(matches!(
        sortitions_view
            .check_proposal(&stacks_client, &mut signer_db, &block)
            .expect_err("Should fail to validate"),
        RejectReason::ConsensusHashMismatch { .. }
    ));
    sortitions_view.signer_state.current_miner = MinerState::NoValidMiner;
    assert!(matches!(
        sortitions_view
            .check_proposal(&stacks_client, &mut signer_db, &block)
            .expect_err("Should fail to validate"),
        RejectReason::InvalidMiner
    ));
    sortitions_view.signer_state.current_miner = MinerState::ActiveMiner {
        current_miner_pkh: current_sortition.data.miner_pkh,
        tenure_id: block.header.consensus_hash.clone(),
        parent_tenure_id: current_sortition.data.parent_tenure_id,
        parent_tenure_last_block: block.header.parent_block_id.clone(),
        parent_tenure_last_block_height: 1,
    };
    sortitions_view
        .check_proposal(&stacks_client, &mut signer_db, &block)
        .expect("Proposal should have validated");

    block.header.pox_treatment = BitVec::zeros(1).unwrap();
    block.header.miner_signature = miner_sk
        .sign(block.header.miner_signature_hash().as_bytes())
        .unwrap();
    assert!(matches!(
        sortitions_view
            .check_proposal(&stacks_client, &mut signer_db, &block)
            .expect_err("Should fail to validate"),
        RejectReason::InvalidBitvec
    ));
}

#[test]
fn check_proposal_miner_pkh_mismatch() {
    let (stacks_client, mut signer_db, miner_sk, mut block, current_sortition, _, sortitions_view) =
        setup_test_environment(function_name!());
    block.header.consensus_hash = current_sortition.data.consensus_hash;
    let different_block_privk = StacksPrivateKey::from_seed(&[2, 3]);
    assert_ne!(different_block_privk, miner_sk);
    block.header.miner_signature = different_block_privk
        .sign(block.header.miner_signature_hash().as_bytes())
        .unwrap();
    assert!(matches!(
        sortitions_view
            .check_proposal(&stacks_client, &mut signer_db, &block)
            .expect_err("Should fail to validate"),
        RejectReason::PubkeyHashMismatch
    ));
}

#[test]
/// We no longer accept *transaction* signatures with high S (because they cause
/// txid malleability), but in *miner* signatures they're still allowed.
fn check_proposal_accepts_high_s_miner_sign() {
    let (stacks_client, mut signer_db, miner_sk, mut block, current_sortition, _, sortitions_view) =
        setup_test_environment(function_name!());
    block.header.consensus_hash = current_sortition.data.consensus_hash;

    block.header.miner_signature = miner_sk
        .sign(block.header.miner_signature_hash().as_bytes())
        .unwrap()
        .with_negated_s();
    assert_eq!(
        sortitions_view.check_proposal(&stacks_client, &mut signer_db, &block),
        Ok(()),
        "should validate"
    );
}

/// Set up a sortition (`cur_sortition`) that reorgs the prior
/// sortition's tenure, whose first block we approved
/// `sortition_timing_secs` before `cur_sortition`'s burn block
/// arrived.
///
/// Returns the signer DB, `cur_sortition`, the approved block of the
/// reorged tenure, and the fork info the node reports for the reorg.
fn setup_reorg_of_prior_sortition(
    test_name: &str,
    sortition_timing_secs: u64,
) -> (SignerDb, SortitionState, BlockInfo, Vec<TenureForkingInfo>) {
    let (_stacks_client, mut signer_db, block_sk, _block, mut cur_sortition, last_sortition, _) =
        setup_test_environment(test_name);
    cur_sortition.data.parent_tenure_id = last_sortition.data.parent_tenure_id.clone();
    let block_pk = StacksPublicKey::from_private(&block_sk);
    cur_sortition.data.miner_pkh = Hash160::from_node_public_key(&block_pk);
    cur_sortition.data.miner_pubkey = Some(block_pk);

    let block_proposal_1 = BlockProposal {
        block: NakamotoBlock::new(
            NakamotoBlockHeader {
                version: 1,
                chain_length: 10,
                burn_spent: 10,
                consensus_hash: last_sortition.data.consensus_hash.clone(),
                parent_block_id: StacksBlockId([0; 32]),
                tx_merkle_root: Sha512Trunc256Sum([0; 32]),
                state_index_root: TrieHash([0; 32]),
                timestamp: 11,
                miner_signature: MessageSignature::empty(),
                signer_signature: vec![],
                pox_treatment: BitVec::ones(1).unwrap(),
                problematic_txs: vec![],
            },
            vec![],
        ),
        burn_height: 2,
        reward_cycle: 1,
        block_proposal_data: BlockProposalData::empty(),
    };
    let mut block_info_1 = BlockInfo::from(block_proposal_1);
    block_info_1.mark_locally_accepted(false).unwrap();
    signer_db.insert_block(&block_info_1).unwrap();

    let sortition_time = SystemTime::UNIX_EPOCH
        + Duration::from_secs(block_info_1.proposed_time + sortition_timing_secs);
    signer_db
        .insert_burn_block(
            &cur_sortition.data.burn_block_hash,
            &cur_sortition.data.consensus_hash,
            3,
            &sortition_time,
            &last_sortition.data.burn_block_hash,
        )
        .unwrap();

    let forking_info = vec![
        TenureForkingInfo {
            burn_block_hash: last_sortition.data.burn_block_hash,
            burn_block_height: 2,
            sortition_id: SortitionId([2; 32]),
            parent_sortition_id: SortitionId([1; 32]),
            consensus_hash: last_sortition.data.consensus_hash,
            was_sortition: true,
            first_block_mined: Some(StacksBlockId([1; 32])),
            stacks_tip_height: None,
            nakamoto_blocks: None,
        },
        TenureForkingInfo {
            burn_block_hash: BurnchainHeaderHash([128; 32]),
            burn_block_height: 1,
            sortition_id: SortitionId([1; 32]),
            parent_sortition_id: SortitionId([0; 32]),
            consensus_hash: cur_sortition.data.parent_tenure_id.clone(),
            was_sortition: true,
            first_block_mined: Some(StacksBlockId([2; 32])),
            stacks_tip_height: None,
            nakamoto_blocks: None,
        },
    ];
    (signer_db, cur_sortition, block_info_1, forking_info)
}

/// Record a second, globally accepted block in the tenure of `first_block`, and mark
/// `first_block` globally accepted too, so the tenure has two globally accepted blocks.
fn add_second_globally_accepted_block(signer_db: &mut SignerDb, first_block: &BlockInfo) {
    let mut first_block = first_block.clone();
    first_block.mark_globally_accepted().unwrap();
    signer_db.insert_block(&first_block).unwrap();

    let mut second_block = first_block.clone();
    second_block.block.header.chain_length += 1;
    second_block.block.header.parent_block_id = first_block.block.block_id();
    signer_db.insert_block(&second_block).unwrap();
    assert_eq!(
        signer_db
            .get_globally_accepted_block_count_in_tenure(&first_block.block.header.consensus_hash)
            .unwrap(),
        2
    );
}

/// Answer one fork-info request from the node mock with `forking_info`
fn respond_with_forking_info(server: &std::net::TcpListener, forking_info: &[TenureForkingInfo]) {
    crate::client::tests::write_response(
        server.try_clone().unwrap(),
        format!("HTTP/1.1 200 Ok\n\n{}", serde_json::json!(forking_info)).as_bytes(),
    );
}

fn reorg_timing_testing(
    test_name: &str,
    first_proposal_burn_block_timing_secs: u64,
    sortition_timing_secs: u64,
) -> (Result<bool, SignerChainstateError>, bool) {
    let (mut signer_db, cur_sortition, block_info_1, forking_info) =
        setup_reorg_of_prior_sortition(test_name, sortition_timing_secs);
    let reorged_tenure = block_info_1.block.header.consensus_hash.clone();
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let result = cur_sortition.data.check_parent_tenure_choice(
            &mut signer_db,
            &client,
            &Duration::from_secs(first_proposal_burn_block_timing_secs),
        );
        // Report whether the reorg of the prior sortition was recorded as sanctioned, so the
        // caller can check that our own signature over its block stops blocking a replacement.
        let superseded = signer_db.is_tenure_superseded(&reorged_tenure).unwrap();
        (result, superseded)
    });

    respond_with_forking_info(&server, &forking_info);
    let (result, superseded) = h.join().unwrap();
    info!("Result: {result:?}, superseded: {superseded}");
    (result, superseded)
}

#[test]
fn check_parent_tenure_choice_reorg_timing_bad() {
    let (result, superseded) = reorg_timing_testing(function_name!(), 30, 31);
    assert!(!result.unwrap(), "Tenure choice should be bad because the reorg occurred in a block whose proposed time was long enough before the sortition");
    assert!(
        !superseded,
        "A reorg we refused must not void the tenure it would have replaced"
    );
}

#[test]
fn check_parent_tenure_choice_reorg_timing_ok() {
    let (result, superseded) = reorg_timing_testing(function_name!(), 30, 29);
    assert!(result.unwrap(), "Tenure choice should be okay because the reorg occurred in a block whose proposed time was close to the sortition");
    assert!(
        superseded,
        "Having sanctioned the reorg, our signature over the reorged tenure's block must stop counting as a conflict"
    );
}

#[test]
fn refused_reorg_supersedes_nothing() {
    // A multi-tenure reorg where the FIRST reorged tenure qualifies (the node saw no blocks in
    // it) but a LATER one fails the rules. The sanction is a verdict on the reorg as a whole,
    // so the qualifying tenure must not be left recorded as superseded: that record voids our
    // signatures over its blocks as conflicts, for a replacement we never permitted.
    let (_stacks_client, mut signer_db, _block_sk, _block, mut cur_sortition, last_sortition, _) =
        setup_test_environment(function_name!());
    cur_sortition.data.parent_tenure_id = last_sortition.data.parent_tenure_id.clone();

    let empty_tenure_ch = ConsensusHash([64; 20]);
    let expected_result = vec![
        // Evaluated first: qualifies via the empty-tenure branch.
        TenureForkingInfo {
            burn_block_hash: BurnchainHeaderHash([64; 32]),
            burn_block_height: 2,
            sortition_id: SortitionId([2; 32]),
            parent_sortition_id: SortitionId([1; 32]),
            consensus_hash: empty_tenure_ch.clone(),
            was_sortition: true,
            first_block_mined: None,
            stacks_tip_height: None,
            nakamoto_blocks: None,
        },
        // Evaluated second: fails, because it mined a block and we have no local knowledge of
        // that block's timing.
        TenureForkingInfo {
            burn_block_hash: last_sortition.data.burn_block_hash,
            burn_block_height: 1,
            sortition_id: SortitionId([1; 32]),
            parent_sortition_id: SortitionId([0; 32]),
            consensus_hash: last_sortition.data.consensus_hash,
            was_sortition: true,
            first_block_mined: Some(StacksBlockId([1; 32])),
            stacks_tip_height: None,
            nakamoto_blocks: None,
        },
        // The built-upon parent tenure itself: skipped by the check, but the client paginates
        // fork info until it reaches it, so the response must end here.
        TenureForkingInfo {
            burn_block_hash: BurnchainHeaderHash([128; 32]),
            burn_block_height: 0,
            sortition_id: SortitionId([0; 32]),
            parent_sortition_id: SortitionId([128; 32]),
            consensus_hash: cur_sortition.data.parent_tenure_id.clone(),
            was_sortition: true,
            first_block_mined: Some(StacksBlockId([2; 32])),
            stacks_tip_height: None,
            nakamoto_blocks: None,
        },
    ];
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let result = cur_sortition.data.check_parent_tenure_choice(
            &mut signer_db,
            &client,
            &Duration::from_secs(30),
        );
        let superseded = signer_db.is_tenure_superseded(&empty_tenure_ch).unwrap();
        (result, superseded)
    });
    crate::client::tests::write_response(
        server,
        format!("HTTP/1.1 200 Ok\n\n{}", serde_json::json!(expected_result)).as_bytes(),
    );
    let (result, superseded) = h.join().unwrap();
    assert!(
        !result.unwrap(),
        "the reorg must be refused: a reorged tenure mined a block we know nothing about"
    );
    assert!(
        !superseded,
        "a refused reorg must supersede nothing, even the tenures in it that individually qualified"
    );
}

#[test]
fn permitted_reorg_survives_recheck() {
    // The mainnet stall at Bitcoin heights 968312-968315: we permit a reorg of a tenure that
    // has one globally accepted block. A second block of that tenure, signed before the reorg
    // was permitted, then lands. When the next sortition's winner is invalid, we fall back to
    // the reorging tenure and check its parent choice again. That re-check must not count
    // the late block and revoke the reorg we already permitted.
    let (mut signer_db, cur_sortition, block_info_1, forking_info) =
        setup_reorg_of_prior_sortition(function_name!(), 29);
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let timing = Duration::from_secs(30);
        let first_check = cur_sortition
            .data
            .check_parent_tenure_choice(&mut signer_db, &client, &timing)
            .unwrap();
        add_second_globally_accepted_block(&mut signer_db, &block_info_1);
        let recheck = cur_sortition
            .data
            .check_parent_tenure_choice(&mut signer_db, &client, &timing)
            .unwrap();
        (first_check, recheck)
    });
    respond_with_forking_info(&server, &forking_info);
    respond_with_forking_info(&server, &forking_info);
    let (first_check, recheck) = h.join().unwrap();
    assert!(
        first_check,
        "The reorg should be permitted: the reorged tenure's only block was poorly timed"
    );
    assert!(
        recheck,
        "A reorg we already permitted for this sortition must stay permitted"
    );
}

#[test]
fn reorg_permitted_for_other_sortition_is_rechecked() {
    // Only a permit granted to *this* sortition is final for it. A tenure that another
    // sortition was permitted to reorg is still judged by the rules, so its two globally
    // accepted blocks refuse this reorg.
    let (mut signer_db, cur_sortition, block_info_1, forking_info) =
        setup_reorg_of_prior_sortition(function_name!(), 29);
    let reorged_tenure = block_info_1.block.header.consensus_hash.clone();
    signer_db
        .mark_tenure_superseded(
            &reorged_tenure,
            2,
            &ConsensusHash([0x42; 20]),
            &BurnchainHeaderHash([0x42; 32]),
        )
        .unwrap();
    add_second_globally_accepted_block(&mut signer_db, &block_info_1);
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        cur_sortition
            .data
            .check_parent_tenure_choice(&mut signer_db, &client, &Duration::from_secs(30))
            .unwrap()
    });
    respond_with_forking_info(&server, &forking_info);
    assert!(
        !h.join().unwrap(),
        "A permit granted to another sortition must not exempt this reorg from the rules"
    );
}

/// The fork info with the reorged tenure's entry having, or not having, a first block on the
/// node's chain, as resolved against a tip at `tip_height` (`None`: a node that does not
/// report its tip's height).
fn with_reorged_tenure(
    forking_info: &[TenureForkingInfo],
    has_reorged_tenure: bool,
    tip_height: Option<u64>,
) -> Vec<TenureForkingInfo> {
    let mut forking_info = forking_info.to_vec();
    forking_info[0].first_block_mined = has_reorged_tenure.then_some(StacksBlockId([1; 32]));
    forking_info[0].stacks_tip_height = tip_height;
    forking_info
}

/// How long the cases below wait on the check, or for its next request to the node, before
/// failing instead of hanging.
const NODE_EXCHANGE_DEADLINE: Duration = Duration::from_secs(20);

/// Answer one fork info request from the node mock with `forking_info`. Fails if the check
/// makes no further request, or a different one.
fn respond_with_fork_info(server: &std::net::TcpListener, forking_info: &[TenureForkingInfo]) {
    server.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + NODE_EXCHANGE_DEADLINE;
    let mut stream = loop {
        match server.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "the check made no further request to the node"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("mock node failed to accept: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    let mut request = [0u8; 1024];
    let _ = stream.read(&mut request).unwrap();
    let response = format!("HTTP/1.1 200 Ok\n\n{}", serde_json::json!(forking_info));
    stream.write_all(response.as_bytes()).unwrap();
    let request = String::from_utf8_lossy(&request);
    let request = request.lines().next().unwrap_or_default();
    assert!(
        request.contains("/v3/tenures/fork_info"),
        "expected a fork info request, got {request}"
    );
}

/// Join the check's thread. Fails if it is still waiting on the node, that is, if it made a
/// request the case did not expect.
fn join_check<T>(h: std::thread::JoinHandle<T>) -> T {
    let deadline = Instant::now() + NODE_EXCHANGE_DEADLINE;
    while !h.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the check is still waiting on the node: it made a request the case did not expect"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    h.join().unwrap()
}

/// Check the parent choice of a sortition that reorgs the prior sortition's tenure T, whose
/// blocks at `globally_accepted_heights` we recorded as globally accepted. The node reports
/// whether T has a block on its chain (`has_reorged_tenure`) and the height of the tip it
/// resolved that against (`tip_height`). The ordinary rules alone refuse this reorg once T
/// has two globally accepted blocks, and permit it (recording a permit) with one. Returns
/// the result and whether a permit was recorded for T.
///
/// The fork info is the only request the check may make of the node.
fn overtaken_tenure_case(
    test_name: &str,
    globally_accepted_heights: &[u64],
    has_reorged_tenure: bool,
    tip_height: Option<u64>,
) -> (Result<bool, SignerChainstateError>, bool) {
    let (mut signer_db, cur_sortition, block_info_1, forking_info) =
        setup_reorg_of_prior_sortition(test_name, 29);
    let reorged_tenure = block_info_1.block.header.consensus_hash.clone();
    for height in globally_accepted_heights {
        let mut block = block_info_1.clone();
        block.block.header.chain_length = *height;
        block.mark_globally_accepted().unwrap();
        signer_db.insert_block(&block).unwrap();
    }
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let result = cur_sortition.data.check_parent_tenure_choice(
            &mut signer_db,
            &client,
            &Duration::from_secs(30),
        );
        let superseded = signer_db.is_tenure_superseded(&reorged_tenure).unwrap();
        (result, superseded)
    });
    respond_with_fork_info(
        &server,
        &with_reorged_tenure(&forking_info, has_reorged_tenure, tip_height),
    );
    join_check(h)
}

#[test]
fn reorg_past_a_tenure_the_node_chain_overtook_is_permitted_without_a_permit() {
    // T's two globally accepted blocks would refuse the reorg, but the node's chain holds none
    // of them and is already taller. T is skipped, not superseded.
    let (result, superseded) = overtaken_tenure_case(
        &format!("{}-two", function_name!()),
        &[10, 11],
        false,
        Some(12),
    );
    assert!(
        result.unwrap(),
        "the overtaken tenure must not refuse the reorg"
    );
    assert!(
        !superseded,
        "skipping an overtaken tenure must record no permit"
    );

    // The same with one globally accepted block: the ordinary rules would permit the reorg and
    // record a permit, which skipping the tenure does not.
    let (result, superseded) =
        overtaken_tenure_case(&format!("{}-one", function_name!()), &[10], false, Some(11));
    assert!(result.unwrap());
    assert!(
        !superseded,
        "skipping an overtaken tenure must record no permit"
    );
}

#[test]
fn a_tenure_is_not_overtaken_by_a_node_chain_no_taller_than_its_accepted_blocks() {
    // A node that has not yet processed T's blocks also reports none of them. Its tip is then
    // not past them, and the ordinary rules apply: two globally accepted blocks refuse.
    for tip_height in [5, 10, 11] {
        let (result, superseded) = overtaken_tenure_case(
            &format!("{}-{tip_height}", function_name!()),
            &[10, 11],
            false,
            Some(tip_height),
        );
        assert!(!result.unwrap(), "tip at {tip_height} must not overtake T");
        assert!(!superseded);
    }
    // With one globally accepted block the ordinary rules still permit, and record it.
    let (result, superseded) =
        overtaken_tenure_case(&format!("{}-one", function_name!()), &[10], false, Some(10));
    assert!(result.unwrap());
    assert!(
        superseded,
        "the ordinary rules record the permit they grant"
    );
}

#[test]
fn a_tenure_on_the_node_chain_is_judged_by_the_ordinary_rules() {
    // The node's chain holds T's blocks, so however tall that chain is, two globally accepted
    // blocks refuse.
    let (result, superseded) = overtaken_tenure_case(function_name!(), &[10, 11], true, Some(12));
    assert!(!result.unwrap());
    assert!(!superseded);
}

#[test]
fn a_tenure_without_globally_accepted_blocks_is_judged_by_the_ordinary_rules() {
    // Only locally accepted: no globally accepted height to compare, and the ordinary rules
    // permit the reorg of a tenure without blocks on the node's chain.
    let (result, superseded) = overtaken_tenure_case(function_name!(), &[], false, Some(12));
    assert!(result.unwrap());
    assert!(
        superseded,
        "the ordinary rules record the permit they grant"
    );
}

#[test]
fn a_node_that_does_not_report_its_tip_height_does_not_overtake_a_tenure() {
    // A node built before the fork info carried the tip's height reports no first block for T
    // either way. Without the height there is nothing to tell an overtaken tenure from one
    // the node has not processed yet, so the ordinary rules apply.
    let (result, superseded) = overtaken_tenure_case(function_name!(), &[10, 11], false, None);
    assert!(
        !result.unwrap(),
        "a missing tip height must not establish the exception"
    );
    assert!(!superseded);
}

#[test]
fn an_overtaken_tenure_stays_overtaken_as_the_chain_grows() {
    // Once the new winner produces blocks, or the chain moves on to a later tenure, its parent
    // choice can be checked again (for instance when it becomes the fallback miner). T must
    // not refuse it then either.
    let (mut signer_db, cur_sortition, block_info_1, forking_info) =
        setup_reorg_of_prior_sortition(function_name!(), 29);
    add_second_globally_accepted_block(&mut signer_db, &block_info_1);
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let timing = Duration::from_secs(30);
        let checks: Vec<bool> = (0..3)
            .map(|_| {
                cur_sortition
                    .data
                    .check_parent_tenure_choice(&mut signer_db, &client, &timing)
                    .unwrap()
            })
            .collect();
        let superseded = signer_db
            .is_tenure_superseded(&block_info_1.block.header.consensus_hash)
            .unwrap();
        (checks, superseded)
    });
    for tip_height in [12, 15, 40] {
        respond_with_fork_info(
            &server,
            &with_reorged_tenure(&forking_info, false, Some(tip_height)),
        );
    }
    let (checks, superseded) = join_check(h);
    assert_eq!(checks, vec![true, true, true]);
    assert!(!superseded);
}

#[test]
fn skipping_an_overtaken_tenure_leaves_our_signatures_in_it_as_conflicts() {
    // We signed a block of T above the node's tip that never reached the group. Skipping T
    // records no permit, so that signature still counts as a conflict for a proposal at its
    // height, as the signing-conflict rules expect.
    let (mut signer_db, cur_sortition, block_info_1, forking_info) =
        setup_reorg_of_prior_sortition(function_name!(), 29);
    add_second_globally_accepted_block(&mut signer_db, &block_info_1);
    let mut outstanding = block_info_1.clone();
    outstanding.block.header.chain_length = 13;
    outstanding.mark_locally_accepted(false).unwrap();
    signer_db.insert_block(&outstanding).unwrap();
    let MockServerClient { server, client, .. } = MockServerClient::new();
    let h = std::thread::spawn(move || {
        let result = cur_sortition
            .data
            .check_parent_tenure_choice(&mut signer_db, &client, &Duration::from_secs(30))
            .unwrap();
        let conflicts = signer_db
            .get_signed_conflicts(13, &Sha512Trunc256Sum([0; 32]))
            .unwrap();
        (result, conflicts)
    });
    respond_with_fork_info(
        &server,
        &with_reorged_tenure(&forking_info, false, Some(12)),
    );
    let (result, conflicts) = join_check(h);
    assert!(result);
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].stacks_height, 13);
    assert!(
        conflicts[0].superseded_by.is_none(),
        "no permit may excuse the outstanding signature"
    );
}

fn make_tenure_change_payload() -> TenureChangePayload {
    TenureChangePayload {
        tenure_consensus_hash: ConsensusHash([0; 20]),
        prev_tenure_consensus_hash: ConsensusHash([0; 20]),
        burn_view_consensus_hash: ConsensusHash([0; 20]),
        previous_tenure_end: StacksBlockId([0; 32]),
        previous_tenure_blocks: 1,
        cause: TenureChangeCause::Extended,
        pubkey_hash: Hash160([0; 20]),
    }
}

fn make_tenure_change_tx(payload: TenureChangePayload) -> StacksTransaction {
    StacksTransaction {
        version: TransactionVersion::Testnet,
        chain_id: 1,
        auth: TransactionAuth::Standard(TransactionSpendingCondition::Singlesig(
            SinglesigSpendingCondition {
                hash_mode: SinglesigHashMode::P2PKH,
                signer: Hash160([0; 20]),
                nonce: 0,
                tx_fee: 0,
                key_encoding: TransactionPublicKeyEncoding::Compressed,
                signature: MessageSignature([0; 65]),
            },
        )),
        anchor_mode: TransactionAnchorMode::Any,
        post_condition_mode: TransactionPostConditionMode::Allow,
        post_conditions: vec![],
        payload: TransactionPayload::TenureChange(payload),
    }
}

fn check_tenure_extend<F>(make_payload: F) -> Result<(), RejectReason>
where
    F: Fn(&mut SortitionState, &NakamotoBlock) -> TenureChangePayload,
{
    let MockServerClient {
        server,
        client: stacks_client,
        config: _,
    } = MockServerClient::new();
    let port = server.local_addr().unwrap().port();
    let (
        _stacks_client,
        mut signer_db,
        block_sk,
        mut block,
        mut cur_sortition,
        _,
        mut sortitions_view,
    ) = setup_test_environment(&format!("{}_{port}", function_name!()));
    block.header.consensus_hash = cur_sortition.data.consensus_hash.clone();
    let mut parent_block_header = make_parent_header_meta(&block_sk, &mut block);
    parent_block_header.burn_view = Some(cur_sortition.data.consensus_hash.clone());
    let response = crate::client::tests::build_get_tenure_tip_response(&parent_block_header);

    let mut payload = make_payload(&mut cur_sortition, &block);
    payload.previous_tenure_end = block.header.parent_block_id.clone();
    let tx = make_tenure_change_tx(payload);
    *block.executed_and_skipped_txs_mut() = vec![tx];
    block.header.sign_miner(&block_sk).unwrap();

    let exit_flag = Arc::new(AtomicBool::new(false));
    let moved_exit_flag = exit_flag.clone();

    let serve = std::thread::spawn(move || {
        crate::client::tests::write_response_nonblockinig(
            &server,
            response.as_bytes(),
            moved_exit_flag,
        );
    });

    sortitions_view.config.read_count_idle_timeout = Duration::from_secs(0);
    let result = sortitions_view.check_proposal(&stacks_client, &mut signer_db, &block);

    exit_flag.store(true, Ordering::SeqCst);
    serve.join().unwrap();
    result
}

#[test]
fn check_tenure_extend_burn_view_change() {
    check_tenure_extend(|_, block| {
        let mut extend_payload = make_tenure_change_payload();
        extend_payload.burn_view_consensus_hash = ConsensusHash([64; 20]);
        extend_payload.tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload.prev_tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload
    })
    .expect("Proposal should validate");
}

#[test]
fn check_tenure_extend_unsupported_cause() {
    check_tenure_extend(|_, block| {
        let mut extend_payload = make_tenure_change_payload();
        extend_payload.cause = TenureChangeCause::ExtendedRuntime;
        extend_payload.burn_view_consensus_hash = ConsensusHash([64; 20]);
        extend_payload.tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload.prev_tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload
    })
    .expect_err("Proposal should not validate");
}

#[test]
fn check_tenure_extend_no_burn_change_during_read_count() {
    check_tenure_extend(|_, block| {
        let mut extend_payload = make_tenure_change_payload();
        extend_payload.cause = TenureChangeCause::ExtendedRuntime;
        extend_payload.burn_view_consensus_hash = ConsensusHash([64; 20]);
        extend_payload.tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload.prev_tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload
    })
    .expect_err("Proposal should not validate");
}

#[test]
fn check_tenure_extend_read_count() {
    check_tenure_extend(|view, block| {
        let mut extend_payload = make_tenure_change_payload();
        extend_payload.cause = TenureChangeCause::ExtendedReadCount;
        extend_payload.burn_view_consensus_hash = view.data.consensus_hash.clone();
        extend_payload.tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload.prev_tenure_consensus_hash = block.header.consensus_hash.clone();
        extend_payload
    })
    .expect("Proposal should validate");
}

#[test]
fn check_sortition_timeout() {
    let signer_db_path = tmp_db_path();
    let mut signer_db = SignerDb::new(signer_db_path).unwrap();

    let block_sk = StacksPrivateKey::from_seed(&[0, 1]);
    let block_pk = StacksPublicKey::from_private(&block_sk);
    let block_pkh = Hash160::from_node_public_key(&block_pk);

    let data = SortitionData {
        miner_pkh: block_pkh.clone(),
        miner_pubkey: None,
        prior_sortition: ConsensusHash([0; 20]),
        parent_tenure_id: ConsensusHash([0; 20]),
        consensus_hash: ConsensusHash([1; 20]),
        burn_header_timestamp: 2,
        burn_block_hash: BurnchainHeaderHash([1; 32]),
    };
    let sortition = SortitionState { data };
    // Ensure we have a burn height to compare against
    let burn_hash = sortition.data.burn_block_hash;
    let consensus_hash = sortition.data.consensus_hash.clone();
    let burn_height = 1;
    let received_time = SystemTime::now();
    signer_db
        .insert_burn_block(
            &burn_hash,
            &consensus_hash,
            burn_height,
            &received_time,
            &BurnchainHeaderHash([0; 32]),
        )
        .unwrap();

    std::thread::sleep(Duration::from_secs(3));
    let address = StacksAddress::p2pkh(false, &StacksPublicKey::new());
    let mut address_weights = HashMap::new();
    address_weights.insert(address.clone(), 10);
    let eval = GlobalStateEvaluator::new(HashMap::new(), address_weights);
    // We have not yet timed out
    assert!(!SortitionState::is_timed_out(
        &consensus_hash,
        &signer_db,
        &eval,
        &address,
        Duration::from_secs(10)
    )
    .unwrap());
    // We are a valid sortition, have an empty tenure, and have now timed out
    assert!(SortitionState::is_timed_out(
        &consensus_hash,
        &signer_db,
        &eval,
        &address,
        Duration::from_secs(0),
    )
    .unwrap());

    // Insert a signed over block so its no longer an empty tenure
    let block_proposal = BlockProposal {
        block: NakamotoBlock::new(
            NakamotoBlockHeader {
                version: 1,
                chain_length: 10,
                burn_spent: 10,
                consensus_hash: sortition.data.consensus_hash.clone(),
                parent_block_id: StacksBlockId([0; 32]),
                tx_merkle_root: Sha512Trunc256Sum([0; 32]),
                state_index_root: TrieHash([0; 32]),
                timestamp: 11,
                miner_signature: MessageSignature::empty(),
                signer_signature: vec![],
                pox_treatment: BitVec::ones(1).unwrap(),
                problematic_txs: vec![],
            },
            vec![],
        ),
        burn_height: 2,
        reward_cycle: 1,
        block_proposal_data: BlockProposalData::empty(),
    };

    let mut block_info = BlockInfo::from(block_proposal);
    block_info.mark_pre_committed().unwrap();
    signer_db.insert_block(&block_info).unwrap();

    // A block we have only pre-committed to must NOT suppress the timeout. A pre-commit carries
    // no signature over the block, and if it never reaches the pre-commit threshold the tenure
    // would otherwise stall forever: the signers that pre-committed could never time the miner
    // out and fall back to the prior miner.
    assert!(SortitionState::is_timed_out(
        &consensus_hash,
        &signer_db,
        &eval,
        &address,
        Duration::from_secs(1),
    )
    .unwrap());

    // Once we actually sign the block, the tenure is no longer empty and must not time out.
    block_info.mark_locally_accepted(false).unwrap();
    signer_db.insert_block(&block_info).unwrap();

    assert!(!SortitionState::is_timed_out(
        &consensus_hash,
        &signer_db,
        &eval,
        &address,
        Duration::from_secs(1),
    )
    .unwrap());
}

/// Test that a tenure change proposal is rejected when a locally-accepted
/// (but not globally-accepted) block already exists in the same tenure.
///
/// This is a regression test: previously, the check used
/// `get_last_globally_accepted_block`, which would miss blocks in
/// `LocallyAccepted` or `PreCommitted` state and incorrectly allow
/// a duplicate tenure change.
#[test]
fn check_tenure_change_rejects_when_locally_accepted_block_exists() {
    let MockServerClient {
        server,
        client: stacks_client,
        config: _,
    } = MockServerClient::new();
    let rand_int = server.local_addr().unwrap().port();

    let (_stacks_client, mut signer_db, block_sk, mut block, cur_sortition, _, sortitions_view) =
        setup_test_environment(&format!("{}_{rand_int}", function_name!()));

    // Set up the block in the current tenure
    block.header.consensus_hash = cur_sortition.data.consensus_hash.clone();
    let parent_block_header = make_parent_header_meta(&block_sk, &mut block);
    let response = crate::client::tests::build_get_tenure_tip_response(&parent_block_header);

    // Insert a locally-accepted block in the same tenure (same consensus_hash).
    // This simulates a miner's first tenure-start block that the signer has
    // locally accepted but that hasn't yet gathered enough signatures to be
    // globally accepted. In practice this block would contain a tenure-change
    // and coinbase tx, but we omit them here because `get_last_accepted_block`
    // only queries by consensus_hash and block state — the block's transactions
    // are irrelevant to the duplicate check.
    let existing_block_proposal = BlockProposal {
        block: NakamotoBlock::new(
            NakamotoBlockHeader {
                version: 1,
                chain_length: 10,
                burn_spent: 10,
                consensus_hash: cur_sortition.data.consensus_hash.clone(),
                parent_block_id: StacksBlockId([0; 32]),
                tx_merkle_root: Sha512Trunc256Sum([0; 32]),
                state_index_root: TrieHash([0; 32]),
                timestamp: 11,
                miner_signature: MessageSignature::empty(),
                signer_signature: vec![],
                pox_treatment: BitVec::ones(1).unwrap(),
                problematic_txs: vec![],
            },
            vec![],
        ),
        burn_height: 2,
        reward_cycle: 1,
        block_proposal_data: BlockProposalData::empty(),
    };
    let mut existing_block_info = BlockInfo::from(existing_block_proposal);
    existing_block_info.mark_locally_accepted(false).unwrap();
    signer_db.insert_block(&existing_block_info).unwrap();

    // Now build a *second* tenure-start block proposal for the same tenure.
    // This simulates the miner attempting to replace their first block (e.g.,
    // with different transactions). The tenure change tx must have
    // cause=BlockFound with a coinbase to be recognized as a tenure-start block.
    let tenure_change_payload = TenureChangePayload {
        tenure_consensus_hash: cur_sortition.data.consensus_hash.clone(),
        prev_tenure_consensus_hash: cur_sortition.data.parent_tenure_id.clone(),
        burn_view_consensus_hash: cur_sortition.data.consensus_hash.clone(),
        previous_tenure_end: block.header.parent_block_id.clone(),
        previous_tenure_blocks: 1,
        cause: TenureChangeCause::BlockFound,
        pubkey_hash: Hash160::from_node_public_key(&StacksPublicKey::from_private(&block_sk)),
    };
    let tenure_change_tx = make_tenure_change_tx(tenure_change_payload);
    let coinbase_tx = StacksTransaction::new(
        TransactionVersion::Testnet,
        TransactionAuth::Standard(TransactionSpendingCondition::new_initial_sighash()),
        TransactionPayload::Coinbase(CoinbasePayload([0; 32]), None, Some(VRFProof::empty())),
    );
    *block.executed_and_skipped_txs_mut() = vec![tenure_change_tx, coinbase_tx];
    block.header.sign_miner(&block_sk).unwrap();

    let exit_flag = Arc::new(AtomicBool::new(false));
    let moved_exit_flag = exit_flag.clone();

    let serve = std::thread::spawn(move || {
        crate::client::tests::write_response_nonblockinig(
            &server,
            response.as_bytes(),
            moved_exit_flag,
        );
    });

    let result = sortitions_view.check_proposal(&stacks_client, &mut signer_db, &block);

    exit_flag.store(true, Ordering::SeqCst);
    serve.join().unwrap();

    // The proposal should be rejected because there's already a locally-accepted
    // block in this tenure. Before the fix, this would have incorrectly passed
    // because get_last_globally_accepted_block would not find the locally-accepted block.
    assert!(
        matches!(result, Err(RejectReason::DuplicateBlockFound)),
        "Expected DuplicateBlockFound rejection when a locally-accepted block exists in the tenure, got: {result:?}"
    );
}

/// Test that a tenure change proposal is accepted when the only block in the
/// same tenure is one the signer has merely pre-committed to (but not signed).
///
/// This is a regression test for a stall seen on mainnet: a signer
/// pre-committed to a tenure-start block that never reached consensus, and
/// then rejected the miner's replacement tenure-start block with
/// `DuplicateBlockFound` because the pre-committed block was treated as
/// accepted. A pre-commit carries no signature, so it is safe to accept a
/// competing proposal at the same height.
#[test]
fn check_tenure_change_accepts_when_only_pre_committed_block_exists() {
    let MockServerClient {
        server,
        client: stacks_client,
        config: _,
    } = MockServerClient::new();
    let rand_int = server.local_addr().unwrap().port();

    let (_stacks_client, mut signer_db, block_sk, mut block, cur_sortition, _, sortitions_view) =
        setup_test_environment(&format!("{}_{rand_int}", function_name!()));

    // Set up the block in the current tenure
    block.header.consensus_hash = cur_sortition.data.consensus_hash.clone();
    let parent_block_header = make_parent_header_meta(&block_sk, &mut block);
    let response = crate::client::tests::build_get_tenure_tip_response(&parent_block_header);

    // Insert a pre-committed block in the same tenure (same consensus_hash).
    // This simulates a miner's first tenure-start block that the signer
    // broadcast a pre-commit for, but that never gathered enough pre-commits
    // to be signed.
    let existing_block_proposal = BlockProposal {
        block: NakamotoBlock::new(
            NakamotoBlockHeader {
                version: 1,
                chain_length: 10,
                burn_spent: 10,
                consensus_hash: cur_sortition.data.consensus_hash.clone(),
                parent_block_id: StacksBlockId([0; 32]),
                tx_merkle_root: Sha512Trunc256Sum([0; 32]),
                state_index_root: TrieHash([0; 32]),
                timestamp: 11,
                miner_signature: MessageSignature::empty(),
                signer_signature: vec![],
                pox_treatment: BitVec::ones(1).unwrap(),
                problematic_txs: vec![],
            },
            vec![],
        ),
        burn_height: 2,
        reward_cycle: 1,
        block_proposal_data: BlockProposalData::empty(),
    };
    let mut existing_block_info = BlockInfo::from(existing_block_proposal);
    existing_block_info.mark_pre_committed().unwrap();
    signer_db.insert_block(&existing_block_info).unwrap();

    // Now build a *second* tenure-start block proposal for the same tenure.
    // This simulates the miner re-proposing its tenure-start block after the
    // first proposal failed to reach consensus.
    let tenure_change_payload = TenureChangePayload {
        tenure_consensus_hash: cur_sortition.data.consensus_hash.clone(),
        prev_tenure_consensus_hash: cur_sortition.data.parent_tenure_id.clone(),
        burn_view_consensus_hash: cur_sortition.data.consensus_hash.clone(),
        previous_tenure_end: block.header.parent_block_id.clone(),
        previous_tenure_blocks: 1,
        cause: TenureChangeCause::BlockFound,
        pubkey_hash: Hash160::from_node_public_key(&StacksPublicKey::from_private(&block_sk)),
    };
    let tenure_change_tx = make_tenure_change_tx(tenure_change_payload);
    let coinbase_tx = StacksTransaction::new(
        TransactionVersion::Testnet,
        TransactionAuth::Standard(TransactionSpendingCondition::new_initial_sighash()),
        TransactionPayload::Coinbase(CoinbasePayload([0; 32]), None, Some(VRFProof::empty())),
    );
    *block.executed_and_skipped_txs_mut() = vec![tenure_change_tx, coinbase_tx];
    block.header.sign_miner(&block_sk).unwrap();

    let exit_flag = Arc::new(AtomicBool::new(false));
    let moved_exit_flag = exit_flag.clone();

    let serve = std::thread::spawn(move || {
        crate::client::tests::write_response_nonblockinig(
            &server,
            response.as_bytes(),
            moved_exit_flag,
        );
    });

    let result = sortitions_view.check_proposal(&stacks_client, &mut signer_db, &block);

    exit_flag.store(true, Ordering::SeqCst);
    serve.join().unwrap();

    // The proposal should be accepted: the signer never signed the
    // pre-committed block, so the replacement tenure-start block does not
    // conflict with anything the signer has committed a signature to.
    assert!(
        result.is_ok(),
        "Expected the tenure change to be accepted when only a pre-committed block exists in the tenure, got: {result:?}"
    );
}

/// A block we have only pre-committed to must not be treated as the tenure's tip: a competing
/// proposal at the same height must pass the block-height check (a pre-commit is supersedable),
/// but it must still count toward miner activity. Once the block is signed, it becomes the
/// tenure's tip and a competing proposal at the same height must be rejected.
#[test]
fn pre_committed_block_does_not_veto_replacement() {
    let (stacks_client, mut signer_db, _block_sk, mut block, cur_sortition, _, _) =
        setup_test_environment(function_name!());

    let tenure_id = cur_sortition.data.consensus_hash.clone();
    block.header.consensus_hash = tenure_id.clone();

    // The originally-proposed block, which we pre-committed to but never signed.
    let existing_block_proposal = BlockProposal {
        block: block.clone(),
        burn_height: 2,
        reward_cycle: 1,
        block_proposal_data: BlockProposalData::empty(),
    };
    let mut existing_block_info = BlockInfo::from(existing_block_proposal);
    existing_block_info.mark_pre_committed().unwrap();
    signer_db.insert_block(&existing_block_info).unwrap();

    // The pre-committed block must not be reported as the tenure's last (signed) block.
    assert!(SortitionData::get_tenure_last_block_info(
        &tenure_id,
        &signer_db,
        Duration::from_secs(30),
        None,
    )
    .unwrap()
    .is_none());

    // A replacement block at the same height.
    let mut replacement = block.clone();
    replacement.header.timestamp += 1;
    assert_ne!(
        replacement.header.signer_signature_hash(),
        block.header.signer_signature_hash()
    );

    assert!(signer_db
        .get_last_activity_time(&tenure_id)
        .unwrap()
        .is_none());

    // The replacement passes the height check. (The stacks-node call inside fails since nothing
    // is listening, which makes the check fall back to assuming the proposal is higher; the
    // point here is that the pre-committed block does not early-reject it.)
    assert!(SortitionData::check_latest_block_in_tenure(
        &tenure_id,
        &replacement,
        &mut signer_db,
        &stacks_client,
        Duration::from_secs(30),
        Duration::from_secs(3),
        SelfAsTip::Counts,
    )
    .unwrap());

    // But conflicting with a fresh pre-commit still counts as miner activity.
    assert!(signer_db
        .get_last_activity_time(&tenure_id)
        .unwrap()
        .is_some());

    // Once we actually sign the original block, it becomes the tenure's tip and the replacement
    // at the same height must be rejected.
    existing_block_info.mark_locally_accepted(false).unwrap();
    signer_db.insert_block(&existing_block_info).unwrap();

    assert!(SortitionData::get_tenure_last_block_info(
        &tenure_id,
        &signer_db,
        Duration::from_secs(30),
        None,
    )
    .unwrap()
    .is_some());

    assert!(!SortitionData::check_latest_block_in_tenure(
        &tenure_id,
        &replacement,
        &mut signer_db,
        &stacks_client,
        Duration::from_secs(30),
        Duration::from_secs(3),
        SelfAsTip::Counts,
    )
    .unwrap());
}

/// The validate-ok and signing-time re-checks run on the very block we pre-committed, and a
/// block is no conflict with itself. Before the carve-out honoured `SelfAsTip::Ignored`, this
/// re-check found the block under check as the tenure's highest pre-committed block, logged a
/// phantom conflict, and credited our own re-evaluation as miner activity.
#[test]
fn pre_committed_block_is_no_conflict_with_itself() {
    let (stacks_client, mut signer_db, _block_sk, mut block, cur_sortition, _, _) =
        setup_test_environment(function_name!());

    let tenure_id = cur_sortition.data.consensus_hash.clone();
    block.header.consensus_hash = tenure_id.clone();

    let mut existing_block_info = BlockInfo::from(BlockProposal {
        block: block.clone(),
        burn_height: 2,
        reward_cycle: 1,
        block_proposal_data: BlockProposalData::empty(),
    });
    existing_block_info.mark_pre_committed().unwrap();
    signer_db.insert_block(&existing_block_info).unwrap();
    assert!(signer_db
        .get_last_activity_time(&tenure_id)
        .unwrap()
        .is_none());

    // Re-check the pre-committed block itself, as validate-ok and signing time do.
    assert!(SortitionData::check_latest_block_in_tenure(
        &tenure_id,
        &block,
        &mut signer_db,
        &stacks_client,
        Duration::from_secs(30),
        Duration::from_secs(3),
        SelfAsTip::Ignored,
    )
    .unwrap());

    // Nothing else is in the tenure, so there was no conflict and no miner activity to count.
    assert!(
        signer_db
            .get_last_activity_time(&tenure_id)
            .unwrap()
            .is_none(),
        "re-checking our own pre-committed block must not be counted as miner activity"
    );
}
