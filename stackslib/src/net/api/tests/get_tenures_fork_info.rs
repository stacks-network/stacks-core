// Copyright (C) 2024 Stacks Open Internet Foundation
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

use std::collections::BTreeMap;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use stacks_common::types::chainstate::{BurnchainHeaderHash, ConsensusHash};
use stacks_common::types::net::PeerHost;

use crate::chainstate::burn::db::sortdb::SortitionDB;
use crate::net::api::get_tenures_fork_info::{GetTenuresForkInfo, TenureForkingInfo};
use crate::net::api::tests::TestRPC;
use crate::net::connection::ConnectionOptions;
use crate::net::http::{HttpRequestContents, HttpRequestPreamble, HttpVersion};
use crate::net::httpcore::{RPCRequestHandler, StacksHttp, StacksHttpRequest};
use crate::net::test::TestEventObserver;
use crate::net::Error as NetError;

fn make_preamble<T: Display, R: Display>(start: &T, stop: &R) -> HttpRequestPreamble {
    HttpRequestPreamble {
        version: HttpVersion::Http11,
        verb: "GET".into(),
        path_and_query_str: format!("/v3/tenures/fork_info/{start}/{stop}"),
        host: PeerHost::DNS("localhost".into(), 0),
        content_type: None,
        content_length: Some(0),
        keep_alive: false,
        headers: BTreeMap::new(),
        set_cookie: Vec::new(),
    }
}

#[test]
fn test_parse_request() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 33333);
    let http = StacksHttp::new(addr, &ConnectionOptions::default());
    let mut handler = GetTenuresForkInfo::default();

    let tests = vec![
        (
            make_preamble(&ConsensusHash([0; 20]), &ConsensusHash([255; 20])),
            Ok((ConsensusHash([0; 20]), ConsensusHash([255; 20]))),
        ),
        (
            make_preamble(&BurnchainHeaderHash([0; 32]), &ConsensusHash([255; 20])),
            Err(NetError::NotFoundError),
        ),
        (
            make_preamble(&ConsensusHash([255; 20]), &BurnchainHeaderHash([0; 32])),
            Err(NetError::NotFoundError),
        ),
    ];

    for (inp, expected_result) in tests.into_iter() {
        handler.restart();
        let parsed_request = http.handle_try_parse_request(&mut handler, &inp, &[]);
        match expected_result {
            Ok((start, stop)) => {
                assert!(parsed_request.is_ok());
                assert_eq!(&handler.start_sortition, &Some(start));
                assert_eq!(&handler.stop_sortition, &Some(stop));
            }
            Err(e) => {
                assert_eq!(e, parsed_request.unwrap_err());
            }
        }
    }
}

/// Every entry of a response spanning several tenures reports the height of the tip its
/// `first_block_mined` was resolved against.
#[test]
fn response_reports_the_tip_height_first_block_mined_was_resolved_against() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 33333);
    let test_observer = TestEventObserver::new();
    let mut rpc_test = TestRPC::setup_nakamoto(function_name!(), &test_observer);
    let tip_tenure = rpc_test.consensus_hash.clone();
    let tip_height = rpc_test.tip_height;

    // The two sortitions with a winner before the tip's.
    let mut earlier_tenures = vec![];
    {
        let sortdb = rpc_test.peer_1.sortdb();
        let mut cursor = SortitionDB::get_block_snapshot_consensus(sortdb.conn(), &tip_tenure)
            .unwrap()
            .unwrap();
        while earlier_tenures.len() < 2 {
            cursor = SortitionDB::get_block_snapshot(sortdb.conn(), &cursor.parent_sortition_id)
                .unwrap()
                .unwrap();
            if cursor.sortition {
                earlier_tenures.push(cursor.consensus_hash.clone());
            }
        }
    }
    let start_tenure = earlier_tenures.last().unwrap().clone();

    let request = StacksHttpRequest::new_for_peer(
        addr.into(),
        "GET".into(),
        format!("/v3/tenures/fork_info/{start_tenure}/{tip_tenure}"),
        HttpRequestContents::new(),
    )
    .unwrap();
    let response: serde_json::Value = rpc_test
        .run_one(request)
        .get_http_payload_ok()
        .unwrap()
        .try_into()
        .unwrap();
    let tenures: Vec<TenureForkingInfo> = serde_json::from_value(response).unwrap();

    let reported: Vec<_> = tenures.iter().map(|t| t.consensus_hash.clone()).collect();
    let mut expected = vec![tip_tenure];
    expected.extend(earlier_tenures);
    assert_eq!(reported, expected);
    assert!(
        tenures[0].first_block_mined.is_some(),
        "the tip's own tenure has a first block on the canonical chain"
    );
    for tenure in tenures.iter() {
        assert_eq!(
            tenure.stacks_tip_height,
            Some(tip_height),
            "tenure {} must report the tip's height",
            tenure.consensus_hash
        );
    }
}
