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

use std::collections::HashSet;

use stacks_common::util::hash::Sha256Sum;
#[cfg(target_family = "wasm")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::Charge::*;
use super::{
    Charge, Group, HOST_FUNCTIONS, LEN_NONE, ParamKind, ResultKind, ValType, host_function,
};

/// Lowercase words of letters and digits joined by one `_` each, starting
/// with a letter.
fn is_name(name: &str) -> bool {
    let is_word = |word: &str| {
        !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    };
    name.starts_with(|c: char| c.is_ascii_lowercase()) && name.split('_').all(is_word)
}

/// The 66 functions of ABI 6.2, group by group, each with its own name.
#[test]
fn table_has_every_function() {
    let groups = [
        (Group::Boundary, 4),
        (Group::Context, 12),
        (Group::BlockData, 13),
        (Group::Storage, 4),
        (Group::Assets, 15),
        (Group::Frames, 2),
        (Group::Calls, 4),
        (Group::Events, 2),
        (Group::Crypto, 10),
    ];
    let expected = groups
        .iter()
        .flat_map(|(group, count)| std::iter::repeat_n(*group, *count));
    assert!(HOST_FUNCTIONS.iter().map(|f| f.group).eq(expected));
    assert_eq!(HOST_FUNCTIONS.len(), 66);

    let mut names = HashSet::new();
    for function in &HOST_FUNCTIONS {
        assert!(is_name(function.name), "{}", function.name);
        assert!(names.insert(function.name), "{}", function.name);
        assert_eq!(host_function(function.name), Some(function));
    }
    assert_eq!(host_function("kv_put"), None);
}

/// The kinds of ABI 6.1 expand to its Wasm types, and its example has the
/// type it gives.
#[test]
fn wasm_types_follow_the_conventions() {
    use ValType::{I32, I64};
    assert_eq!(ParamKind::I32.wasm(), [I32]);
    assert_eq!(ParamKind::U128.wasm(), [I64, I64]);
    assert_eq!(ParamKind::Principal.wasm(), [I32, I32]);
    assert_eq!(ParamKind::Bytes.wasm(), [I32, I32]);
    assert_eq!(ParamKind::FixedBytes(32).wasm(), [I32]);
    assert_eq!(ParamKind::Out(16).wasm(), [I32]);
    assert_eq!(ParamKind::Buf.wasm(), [I32, I32]);

    assert_eq!(ResultKind::None.wasm(), None);
    for result in [
        ResultKind::I32,
        ResultKind::Len,
        ResultKind::LenOrNone,
        ResultKind::Status(&[1]),
        ResultKind::Bool,
    ] {
        assert_eq!(result.wasm(), Some(I32));
    }

    // `(param i64 i64 i32 i32) (result i32)`
    let stx_burn = host_function("stx_burn").unwrap();
    assert_eq!(stx_burn.wasm_params(), [I64, I64, I32, I32]);
    assert_eq!(stx_burn.result.wasm(), Some(I32));

    let call = host_function("call").unwrap();
    assert_eq!(call.wasm_params(), [I32; 10]);
    assert_eq!(call.result, ResultKind::Len);
    assert_eq!(host_function("abort").unwrap().result.wasm(), None);
}

/// "None" is distinct from every negated length (ABI 6.1): no value a `len`
/// function writes is `2^31` bytes long.
#[test]
fn len_none_is_no_negated_length() {
    assert_eq!(i64::from(LEN_NONE), -(1 << 31));
    assert_eq!(LEN_NONE.checked_neg(), None);
}

/// The functions with a "none" result are those ABI 6.2 gives one, and each
/// writes a `buf`, as every `len` function does.
#[test]
fn len_functions_write_a_buf() {
    let mut with_none = Vec::new();
    for function in HOST_FUNCTIONS {
        let is_len = matches!(function.result, ResultKind::Len | ResultKind::LenOrNone);
        let has_buf = function.params.iter().any(|p| p.kind == ParamKind::Buf);
        assert_eq!(is_len, has_buf, "{}", function.name);
        if function.result == ResultKind::LenOrNone {
            with_none.push(function.name);
        }
    }
    assert_eq!(
        with_none,
        [
            "sponsor",
            "tenure_miner_address",
            "burn_block_pox_addr",
            "kv_get",
            "nft_owner",
        ]
    );
}

/// Parameters have their own valid names and sizes, and status codes
/// increase from 1.
#[test]
fn signatures_are_well_formed() {
    for function in &HOST_FUNCTIONS {
        let name = function.name;
        let mut names = HashSet::new();
        for param in function.params {
            assert!(is_name(param.name), "{name}");
            assert!(names.insert(param.name), "{name}");
            if let ParamKind::FixedBytes(size) | ParamKind::Out(size) = param.kind {
                assert!(size > 0, "{name}");
            }
        }
        if let ResultKind::Status(codes) = function.result {
            assert!(codes.first().is_some_and(|code| *code > 0), "{name}");
            assert!(codes.is_sorted_by(|a, b| a < b), "{name}");
        }
    }
}

/// Closing a frame is charged per entry it holds, by the one function that
/// closes it: `frame_close` a module-opened frame, `call` the callee's. No
/// other function carries the charge, so no frame is charged twice.
#[test]
fn closing_a_frame_is_charged_per_entry() {
    for function in &HOST_FUNCTIONS {
        let closes = matches!(function.name, "frame_close" | "call");
        assert_eq!(
            function.charges.contains(&FrameEntries),
            closes,
            "{}",
            function.name
        );
    }
}

/// Every charge formula keeps the rules of [`super::Charge`].
#[test]
fn charges_are_well_formed() {
    for function in &HOST_FUNCTIONS {
        let name = function.name;
        let charges = function.charges;
        let kind = |param: &str| function.param(param).map(|param| param.kind);

        assert_eq!(charges.first(), Some(&Base), "{name}");
        let reads = charges.iter().any(|c| matches!(c, Read(_)));
        let writes = charges.iter().any(|c| matches!(c, Write(_)));
        let mut terms = HashSet::new();
        for charge in charges {
            // A storage access has one term; no other term repeats.
            let term = match *charge {
                Read(_) => Read(0),
                Write(_) => Write(0),
                other => other,
            };
            assert!(terms.insert(term), "{name}");
            let valid = match *charge {
                Base => true,
                Input(param) => {
                    matches!(kind(param), Some(ParamKind::Bytes | ParamKind::Principal))
                }
                Output(param) => matches!(kind(param), Some(ParamKind::Buf | ParamKind::I32)),
                Read(count) | Write(count) => count > 0,
                ReadBytes(param) => reads && kind(param) == Some(ParamKind::Buf),
                WrittenBytes(param) => writes && kind(param) == Some(ParamKind::Bytes),
                // The two functions that close a frame.
                FrameEntries => matches!(name, "frame_close" | "call"),
            };
            assert!(valid, "{name}: {charge:?}");
        }

        // Every input and output of variable length is charged per byte.
        for param in function.params {
            let term = match param.kind {
                ParamKind::Bytes | ParamKind::Principal => Input(param.name),
                ParamKind::Buf => Output(param.name),
                _ => continue,
            };
            assert!(charges.contains(&term), "{name}: {}", param.name);
        }
    }
}

/// Storage is charged per byte read and per byte written at separate
/// prices.
#[test]
fn storage_charges_separate_reads_and_writes() {
    let charges = |name: &str| host_function(name).unwrap().charges;

    let get = charges("kv_get");
    assert!(get.contains(&ReadBytes("out")));
    assert!(!get.contains(&WrittenBytes("out")));

    let set = charges("kv_set");
    assert!(set.contains(&WrittenBytes("value")));
    assert!(!set.contains(&ReadBytes("value")));
    assert!(!set.iter().any(|c| matches!(c, Read(_))));

    // A storage key or an NFT identifier is charged only as input (ABI 8.1,
    // 9.2).
    for function in &HOST_FUNCTIONS {
        let per_byte = |c: &_| matches!(c, ReadBytes("key" | "id") | WrittenBytes("key" | "id"));
        assert!(!function.charges.iter().any(per_byte), "{}", function.name);
    }
}

/// The functions that write state are the storage writes and asset
/// mutations that ABI 7.4 forbids in a read-only frame. `frame_open` and
/// `call` are forbidden there only for some arguments (an allowance kind, a
/// non-read-only callee), which the table cannot say, and `emit` is allowed
/// (ABI 7.1, 7.4).
#[test]
fn writers_are_the_read_only_rule() {
    let writers: Vec<_> = HOST_FUNCTIONS
        .iter()
        .filter(|function| function.writes_state())
        .map(|function| function.name)
        .collect();
    assert_eq!(
        writers,
        [
            "kv_set",
            "kv_delete",
            "ft_set_cap",
            "ft_mint",
            "ft_burn",
            "ft_transfer",
            "nft_mint",
            "nft_burn",
            "nft_transfer",
            "stx_transfer",
            "stx_burn",
        ]
    );
    for name in ["frame_open", "emit", "call"] {
        assert!(!host_function(name).unwrap().writes_state(), "{name}");
    }
}

/// A text form of the table that this test defines, one line per function,
/// so the pin does not depend on Rust's `Debug` output, which may change
/// between releases. The matches have no wildcard arm, so a new variant does
/// not compile until it has a form here.
fn pin_text() -> String {
    let group = |group: Group| match group {
        Group::Boundary => "boundary",
        Group::Context => "context",
        Group::BlockData => "block-data",
        Group::Storage => "storage",
        Group::Assets => "assets",
        Group::Frames => "frames",
        Group::Calls => "calls",
        Group::Events => "events",
        Group::Crypto => "crypto",
    };
    let kind = |kind: ParamKind| match kind {
        ParamKind::I32 => "i32".to_string(),
        ParamKind::U128 => "u128".to_string(),
        ParamKind::Principal => "principal".to_string(),
        ParamKind::Bytes => "bytes".to_string(),
        ParamKind::FixedBytes(size) => format!("bytes<{size}>"),
        ParamKind::Out(size) => format!("out<{size}>"),
        ParamKind::Buf => "buf".to_string(),
    };
    let result = |result: ResultKind| match result {
        ResultKind::None => "none".to_string(),
        ResultKind::I32 => "i32".to_string(),
        ResultKind::Len => "len".to_string(),
        ResultKind::LenOrNone => "len-or-none".to_string(),
        ResultKind::Status(codes) => {
            let codes: Vec<_> = codes.iter().map(i32::to_string).collect();
            format!("status[{}]", codes.join(", "))
        }
        ResultKind::Bool => "bool".to_string(),
    };
    let charge = |charge: Charge| match charge {
        Base => "base".to_string(),
        Input(param) => format!("input({param})"),
        Output(param) => format!("output({param})"),
        Read(count) => format!("read({count})"),
        Write(count) => format!("write({count})"),
        ReadBytes(param) => format!("read-bytes({param})"),
        WrittenBytes(param) => format!("written-bytes({param})"),
        FrameEntries => "frame-entries".to_string(),
    };
    let mut text = String::new();
    for function in &HOST_FUNCTIONS {
        let params: Vec<_> = function
            .params
            .iter()
            .map(|param| format!("{}: {}", param.name, kind(param.kind)))
            .collect();
        let charges: Vec<_> = function.charges.iter().copied().map(charge).collect();
        text += &format!(
            "{} {} ({}) -> {} = {}\n",
            function.name,
            group(function.group),
            params.join(", "),
            result(function.result),
            charges.join(" + "),
        );
    }
    text
}

/// The text form has one line per function, in the notation of the ABI.
#[test]
fn pin_text_form() {
    let text = pin_text();
    assert_eq!(text.lines().count(), HOST_FUNCTIONS.len());
    assert!(text.contains(
        "kv_get storage (key: bytes, out: buf) -> len-or-none = \
         base + input(key) + read(1) + read-bytes(out) + output(out)\n"
    ));
    assert!(text.contains(
        "secp256k1_recover crypto (hash: bytes<32>, sig: bytes<65>, out: out<33>) \
         -> status[1, 2] = base\n"
    ));
}

/// The table is pinned, so that no change to it goes unnoticed. Once the ABI
/// version is frozen, its functions, signatures, and status codes never change
/// and a new function arrives in a new version (ABI 11). The prices its
/// charge formulas use belong to the fuel schedule, which may change only at
/// an epoch (ABI 9.2). From then on, a change to the table is a consensus
/// change: update the digest only for a change meant to be one. The digest is
/// over [`pin_text`], which this file defines, so a change to how Rust formats
/// values does not trip it; a change to `pin_text` itself does, and needs the
/// digest updated with it.
#[test]
fn table_is_pinned() {
    let digest = Sha256Sum::from_data(pin_text().as_bytes());
    assert_eq!(
        digest.to_hex(),
        "a4fdb5c81b34212ca54fddab8b23e8a33f4033bb3d987caf267a23a0abeb2dfd",
        "HOST_FUNCTIONS changed: once the ABI version is frozen, this is a \
         consensus change; read the comment on `table_is_pinned` before \
         updating the digest"
    );
}
