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

//! Network faults that are hard to cause with real sockets, injected through the in-memory
//! transport.

use crate::net::test::*;
use crate::net::transport::memory::{Link, MemoryNetwork};
use crate::util_lib::test::*;

fn memory_peer_config(test_name: &str, net: &MemoryNetwork) -> TestPeerConfig {
    let mut config = TestPeerConfig::new(test_name, 0, 0);
    config.memory_network = Some(net.clone());
    config
}

/// Whether `peer` has an authenticated conversation with `other`, on a connection it opened.
fn is_connected(peer: &TestPeer, other: &TestPeer) -> bool {
    peer.network
        .get_event_id(&other.to_neighbor().addr)
        .and_then(|event_id| peer.network.get_p2p_convo(event_id))
        .is_some_and(|convo| convo.is_authenticated())
}

/// Step both peers until `done` holds.  Panics after `max_steps`.
fn step_until<F>(peer_1: &mut TestPeer, peer_2: &mut TestPeer, max_steps: usize, done: F)
where
    F: Fn(&TestPeer, &TestPeer) -> bool,
{
    for _ in 0..max_steps {
        if done(peer_1, peer_2) {
            return;
        }
        let _ = peer_1.step();
        let _ = peer_2.step();
    }
    panic!("condition not reached after {max_steps} steps");
}

/// Two peers lose the network between them: their connection is reset, and new connections are
/// refused.  They drop each other, can't reconnect while partitioned, and reconnect once the
/// network comes back.
#[test]
fn test_partition_and_heal() {
    with_timeout(600, || {
        let net = MemoryNetwork::new();
        let mut peer_1 = TestPeer::new(memory_peer_config(function_name!(), &net));
        let mut peer_2 = TestPeer::new(memory_peer_config(function_name!(), &net));
        let port_1 = peer_1.config.server_port;
        let port_2 = peer_2.config.server_port;

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        step_until(&mut peer_1, &mut peer_2, 1000, is_connected);

        // partition
        net.set_link(port_1, port_2, Link::Down);
        assert!(net.disconnect(port_1, port_2) > 0);

        // both sides see the reset and drop the conversation
        step_until(&mut peer_1, &mut peer_2, 100, |peer_1, peer_2| {
            peer_1.network.peers.is_empty() && peer_2.network.peers.is_empty()
        });

        // peer 1 keeps trying, but can't get through
        let walks_before = peer_1.network.walk_total_step_count;
        for _ in 0..50 {
            let _ = peer_1.step();
            let _ = peer_2.step();
            assert!(!is_connected(&peer_1, &peer_2));
            assert!(peer_2.network.peers.is_empty());
        }
        assert!(peer_1.network.walk_total_step_count > walks_before);

        // heal
        net.set_link(port_1, port_2, Link::Up);
        step_until(&mut peer_1, &mut peer_2, 1000, is_connected);
    })
}

/// The network between two connected peers silently drops everything, without resetting the
/// connection: a half-open connection, as left behind by a crashed host or a NAT that forgot the
/// mapping.  Nothing tells the peers that the connection is dead, so they have to notice on their
/// own, from the missing replies, and drop it.
#[test]
fn test_silent_link_failure() {
    with_timeout(600, || {
        let net = MemoryNetwork::new();
        let mut configs = [
            memory_peer_config(function_name!(), &net),
            memory_peer_config(function_name!(), &net),
        ];
        for config in configs.iter_mut() {
            // ask for a ping every second, and give up a second after a missed one
            config.connection_opts.heartbeat = 1;
            config.connection_opts.neighbor_request_timeout = 1;
        }
        let [config_1, config_2] = configs;
        let mut peer_1 = TestPeer::new(config_1);
        let mut peer_2 = TestPeer::new(config_2);
        let port_1 = peer_1.config.server_port;
        let port_2 = peer_2.config.server_port;

        peer_1.add_neighbor(&mut peer_2.to_neighbor(), None, true);
        step_until(&mut peer_1, &mut peer_2, 1000, is_connected);

        // from now on, bytes vanish in both directions, but the connection stays open
        net.set_link(port_1, port_2, Link::Down);

        // each step takes at most 100ms, so this is about a minute
        step_until(&mut peer_1, &mut peer_2, 600, |peer_1, peer_2| {
            !is_connected(peer_1, peer_2) && peer_2.network.peers.is_empty()
        });
    })
}
