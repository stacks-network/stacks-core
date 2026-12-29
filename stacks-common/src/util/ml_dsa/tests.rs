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

//! Tests of the ML-DSA-65 wrapper: codecs, the signed-message digest, the NIST ACVP and
//! Wycheproof verification vectors, and a differential test against `aws-lc-rs`, an
//! independent implementation (C, from mldsa-native) used here as a test oracle only.

use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use pinny::tag;
use proptest::prelude::*;
use serde_json::Value;

use super::*;
use crate::util::hash::{hex_bytes, to_hex, Sha256Sum};

/// ML-DSA-65 parameters that locate the parts of an encoded signature (FIPS 204 Table 1 and
/// Algorithm 26): `c~` is the first `LAMBDA_BYTES` (`lambda / 4`) bytes, the hint is the last
/// `OMEGA + K` bytes (`OMEGA` index bytes, then one cumulative count per polynomial), and `z` is
/// between (`L` polynomials of 256 coefficients, 20 bits each since `gamma1` is `2^19`).
const LAMBDA_BYTES: usize = 192 / 4;
const OMEGA: usize = 55;
const K: usize = 6;
const L: usize = 5;
const HINT_START: usize = ML_DSA_65_SIGNATURE_LENGTH - OMEGA - K;
const _: () = assert!(LAMBDA_BYTES + L * 256 * 20 / 8 == HINT_START);

/// A fixed seed for test key `i`, so that every run checks the same inputs.
fn test_seed(i: u32) -> [u8; ML_DSA_SEED_LENGTH] {
    Sha256Sum::from_data(&i.to_be_bytes()).0
}

/// Sign deterministically (`rnd` = 0), so that a failure can be reproduced from its inputs.
fn sign_deterministic(privk: &MlDsa65PrivateKey, message: &[u8]) -> MlDsa65Signature {
    let signature = privk
        .key
        .sign_deterministic(message, &[])
        .expect("signing failed");
    MlDsa65Signature(signature.encode().into())
}

/// Verify with this module, from bytes: a wrong length is a rejection.
fn ours_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    match (
        MlDsa65PublicKey::from_bytes(public_key),
        MlDsa65Signature::from_bytes(signature),
    ) {
        (Some(public_key), Some(signature)) => public_key.verify(message, &signature),
        _ => false,
    }
}

/// Verify with `aws-lc-rs` (empty context, the only one its stable API offers).
fn aws_lc_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(message, signature)
        .is_ok()
}

/// Both verifiers must agree on every input, and with `expected` when it is given.
fn check(case: &str, public_key: &[u8], message: &[u8], signature: &[u8], expected: Option<bool>) {
    let ours = ours_verify(public_key, message, signature);
    let theirs = aws_lc_verify(public_key, message, signature);
    assert_eq!(
        ours,
        theirs,
        "{case}: this module says {ours}, aws-lc-rs says {theirs}\npk={}\nmsg={}\nsig={}",
        to_hex(public_key),
        to_hex(message),
        to_hex(signature)
    );
    if let Some(expected) = expected {
        assert_eq!(ours, expected, "{case}: expected {expected}");
    }
}

/// Non-canonical hint encodings of `signature`, each of which FIPS 204 `HintBitUnpack`
/// (Algorithm 21) must reject: indices out of order or repeated within a polynomial, non-zero
/// padding, a count above `OMEGA`, and counts that decrease.
fn hint_mutations(signature: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let count = |s: &[u8], i: usize| usize::from(s[HINT_START + OMEGA + i]);
    let total = count(signature, K - 1);
    let mut out = vec![];
    let mut start = 0;
    for i in 0..K {
        let end = count(signature, i);
        if end >= start + 2 {
            let mut s = signature.to_vec();
            s.swap(HINT_START + start, HINT_START + start + 1);
            out.push(("hint: two indices swapped", s));
            let mut s = signature.to_vec();
            s[HINT_START + start + 1] = s[HINT_START + start];
            out.push(("hint: repeated index", s));
        }
        start = end;
    }
    if total < OMEGA {
        for v in [1u8, 0xff] {
            let mut s = signature.to_vec();
            s[HINT_START + total] = v;
            out.push(("hint: non-zero padding after the last index", s));
        }
        let mut s = signature.to_vec();
        s[HINT_START + OMEGA - 1] = 1;
        out.push(("hint: non-zero last padding byte", s));
        if total > 0 {
            // The same set of hints if a decoder ORs the bits together.
            let mut s = signature.to_vec();
            s[HINT_START + total] = s[HINT_START + total - 1];
            s[HINT_START + OMEGA + K - 1] += 1;
            out.push(("hint: last index duplicated and counted", s));
        }
    }
    for v in [OMEGA as u8 + 1, 0xff] {
        let mut s = signature.to_vec();
        s[HINT_START + OMEGA + K - 1] = v;
        out.push(("hint: final count above omega", s));
    }
    if count(signature, K - 1) < 0xff {
        let mut s = signature.to_vec();
        s[HINT_START + OMEGA] = (count(signature, K - 1) as u8) + 1;
        out.push(("hint: counts decrease", s));
    }
    out
}

#[test]
fn sign_and_verify() {
    let privk = MlDsa65PrivateKey::random();
    let pubk = MlDsa65PublicKey::from_private(&privk);
    let message = b"hello world";
    let signature = privk.sign(message).unwrap();
    assert!(pubk.verify(message, &signature));
    assert!(!pubk.verify(b"hello world!", &signature));
    assert!(!pubk.verify(b"", &signature));

    let other = MlDsa65PublicKey::from_private(&MlDsa65PrivateKey::random());
    assert!(!other.verify(message, &signature));

    // The empty context string is part of what is signed.
    assert!(pubk.verify_with_context(message, &[], &signature));
    assert!(!pubk.verify_with_context(message, b"x", &signature));
}

#[test]
fn signing_is_hedged() {
    // Hedged signing draws a fresh `rnd` each time, so two signatures of one message differ;
    // deterministic signing gives the same one every time. All of them verify.
    let privk = MlDsa65PrivateKey::from_seed(&test_seed(0));
    let pubk = MlDsa65PublicKey::from_private(&privk);
    let message = b"message";
    let first = privk.sign(message).unwrap();
    let second = privk.sign(message).unwrap();
    assert_ne!(first, second);
    assert!(pubk.verify(message, &first));
    assert!(pubk.verify(message, &second));
    assert_eq!(
        sign_deterministic(&privk, message),
        sign_deterministic(&privk, message)
    );
}

#[test]
fn private_key_from_seed() {
    let seed = test_seed(1);
    let privk = MlDsa65PrivateKey::from_seed(&seed);
    let pubk = MlDsa65PublicKey::from_private(&privk);
    assert_eq!(
        pubk,
        MlDsa65PublicKey::from_private(&MlDsa65PrivateKey::from_slice(&seed).unwrap())
    );
    assert_ne!(
        pubk,
        MlDsa65PublicKey::from_private(&MlDsa65PrivateKey::from_seed(&test_seed(2)))
    );

    // The same seed gives the same key in an independent implementation.
    for i in 0..20 {
        let seed = test_seed(i);
        let theirs = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        let ours = MlDsa65PublicKey::from_private(&MlDsa65PrivateKey::from_seed(&seed));
        assert_eq!(ours.as_bytes(), theirs.public_key().as_ref());
    }

    for len in [0, 31, 33, 64] {
        assert!(MlDsa65PrivateKey::from_slice(&vec![7; len]).is_err());
    }
}

#[test]
fn private_key_debug_is_redacted() {
    let seed = [0xab; ML_DSA_SEED_LENGTH];
    let debug = format!("{:?}", MlDsa65PrivateKey::from_seed(&seed));
    assert!(!debug.contains("ab"), "{debug}");
    assert!(!debug.contains("171"), "{debug}");
}

#[test]
fn debug_prints_a_short_prefix() {
    let privk = MlDsa65PrivateKey::from_seed(&test_seed(7));
    let pubk = MlDsa65PublicKey::from_private(&privk);
    let signature = sign_deterministic(&privk, b"debug");

    let debug = format!("{pubk:?}");
    assert_eq!(
        debug,
        format!("MlDsa65PublicKey({}…)", &pubk.to_hex()[..16])
    );
    let debug = format!("{signature:?}");
    assert_eq!(
        debug,
        format!("MlDsa65Signature({}…)", &signature.to_hex()[..16])
    );
    assert!(debug.len() < 64, "{debug}");
    // A structure that holds one stays short too.
    assert!(format!("{:?}", Some((pubk.clone(), signature.clone()))).len() < 128);

    // `Display` and hex are the full encoding.
    assert_eq!(pubk.to_string().len(), 2 * ML_DSA_65_PUBLIC_KEY_LENGTH);
    assert_eq!(signature.to_string(), signature.to_hex());
    assert_eq!(signature.to_hex().len(), 2 * ML_DSA_65_SIGNATURE_LENGTH);
}

#[test]
fn scheme_codec() {
    assert_eq!(PqSignatureScheme::MlDsa65.serialize_to_vec(), vec![1]);
    assert_eq!(
        PqSignatureScheme::consensus_deserialize(&mut &[1u8][..]).unwrap(),
        PqSignatureScheme::MlDsa65
    );
    // Every other value is refused.
    for byte in (0..=u8::MAX).filter(|b| *b != 1) {
        assert!(
            PqSignatureScheme::consensus_deserialize(&mut &[byte][..]).is_err(),
            "{byte}"
        );
    }
    assert!(PqSignatureScheme::consensus_deserialize(&mut &[][..]).is_err());
}

#[test]
fn public_key_and_signature_codec() {
    let privk = MlDsa65PrivateKey::from_seed(&test_seed(3));
    let pubk = MlDsa65PublicKey::from_private(&privk);
    let signature = sign_deterministic(&privk, b"codec");

    let pubk_bytes = pubk.serialize_to_vec();
    assert_eq!(pubk_bytes.len(), ML_DSA_65_PUBLIC_KEY_LENGTH);
    assert_eq!(pubk_bytes, pubk.as_bytes().to_vec());
    assert_eq!(
        MlDsa65PublicKey::consensus_deserialize(&mut &pubk_bytes[..]).unwrap(),
        pubk
    );
    let sig_bytes = signature.serialize_to_vec();
    assert_eq!(sig_bytes.len(), ML_DSA_65_SIGNATURE_LENGTH);
    assert_eq!(
        MlDsa65Signature::consensus_deserialize(&mut &sig_bytes[..]).unwrap(),
        signature
    );

    // A stream that ends early is refused at every length.
    for len in 0..ML_DSA_65_PUBLIC_KEY_LENGTH {
        assert!(MlDsa65PublicKey::consensus_deserialize(&mut &pubk_bytes[..len]).is_err());
    }
    for len in 0..ML_DSA_65_SIGNATURE_LENGTH {
        assert!(MlDsa65Signature::consensus_deserialize(&mut &sig_bytes[..len]).is_err());
    }

    // A slice of any other length is refused.
    let long = [0u8; ML_DSA_65_SIGNATURE_LENGTH + 1];
    for len in 0..=ML_DSA_65_SIGNATURE_LENGTH + 1 {
        assert_eq!(
            MlDsa65PublicKey::from_bytes(&long[..len]).is_some(),
            len == ML_DSA_65_PUBLIC_KEY_LENGTH
        );
        assert_eq!(
            MlDsa65Signature::from_bytes(&long[..len]).is_some(),
            len == ML_DSA_65_SIGNATURE_LENGTH
        );
    }

    // A signature is checked for its length only: a malformed one decodes, then fails to
    // verify.
    let malformed = MlDsa65Signature([0xff; ML_DSA_65_SIGNATURE_LENGTH]);
    let decoded =
        MlDsa65Signature::consensus_deserialize(&mut &malformed.serialize_to_vec()[..]).unwrap();
    assert!(!pubk.verify(b"codec", &decoded));
}

#[test]
fn public_key_and_signature_serde() {
    let privk = MlDsa65PrivateKey::from_seed(&test_seed(4));
    let pubk = MlDsa65PublicKey::from_private(&privk);
    let signature = sign_deterministic(&privk, b"serde");

    let json = serde_json::to_string(&pubk).unwrap();
    assert_eq!(json, format!("\"{}\"", pubk.to_hex()));
    assert_eq!(
        serde_json::from_str::<MlDsa65PublicKey>(&json).unwrap(),
        pubk
    );
    let json = serde_json::to_string(&signature).unwrap();
    assert_eq!(
        serde_json::from_str::<MlDsa65Signature>(&json).unwrap(),
        signature
    );

    let short = format!("\"{}\"", &pubk.to_hex()[2..]);
    assert!(serde_json::from_str::<MlDsa65PublicKey>(&short).is_err());
    let long = format!("\"{}00\"", signature.to_hex());
    assert!(serde_json::from_str::<MlDsa65Signature>(&long).is_err());

    let scheme = serde_json::to_string(&PqSignatureScheme::MlDsa65).unwrap();
    assert_eq!(
        serde_json::from_str::<PqSignatureScheme>(&scheme).unwrap(),
        PqSignatureScheme::MlDsa65
    );
    // A name that is not a variant is refused.
    assert!(serde_json::from_str::<PqSignatureScheme>("\"MlDsa44\"").is_err());
}

/// The block-acceptance digest becomes part of consensus once signatures are required in block
/// headers. These values were computed independently (Python `hashlib`, `sha512_256`) from the
/// layout documented on `signed_message_digest`; a change to the tag, the layout, or the hash
/// breaks every signature already made, so this test must never be updated to match new code.
#[test]
fn block_acceptance_digest_is_pinned() {
    let hash = Sha512Trunc256Sum(std::array::from_fn(|i| i as u8));
    let domain = PqSignedMessageDomain::BlockAcceptance;
    assert_eq!(domain.tag(), b"stacks-pq-block-acceptance-v1");
    assert_eq!(
        signed_message_digest(domain, 1, &hash).to_hex(),
        "26cd87e83b2d0696b932a19aaad68ca2400f07c3714d672eddce632e0b1046b3",
        "the block-acceptance digest must not change: signatures over it are consensus data"
    );
    assert_eq!(
        signed_message_digest(domain, 0x8000_0000, &hash).to_hex(),
        "dc372b3fa29f643e6bf6b37ae33db16907e6fb592369eb99c6290e695e3668e7",
        "the block-acceptance digest must not change: signatures over it are consensus data"
    );
}

#[test]
fn digest_binds_chain_id_and_hash() {
    let domain = PqSignedMessageDomain::BlockAcceptance;
    assert!(domain.tag().len() <= usize::from(u8::MAX));
    let hash = Sha512Trunc256Sum([0x11; 32]);
    let digest = signed_message_digest(domain, 1, &hash);
    assert_ne!(digest, signed_message_digest(domain, 2, &hash));
    for byte in 0..32 {
        let mut other = hash.clone();
        other.0[byte] ^= 1;
        assert_ne!(digest, signed_message_digest(domain, 1, &other));
    }
    // A signature over the digest does not verify against the bare hash, or the reverse.
    let privk = MlDsa65PrivateKey::from_seed(&test_seed(5));
    let pubk = MlDsa65PublicKey::from_private(&privk);
    let signature = privk.sign(digest.as_bytes()).unwrap();
    assert!(pubk.verify(digest.as_bytes(), &signature));
    assert!(!pubk.verify(hash.as_bytes(), &signature));
}

/// NIST ACVP ML-DSA sigVer vectors for ML-DSA-65, external interface, pure signing. Each test
/// has its own context string. See the file's `selection` field for what was kept.
#[test]
fn acvp_sigver_vectors() {
    let file: Value =
        serde_json::from_str(include_str!("testdata/ml_dsa_65_acvp_sigver.json")).unwrap();
    let mut count = 0;
    for group in file["testGroups"].as_array().unwrap() {
        assert_eq!(group["parameterSet"], "ML-DSA-65");
        assert_eq!(group["signatureInterface"], "external");
        assert_eq!(group["preHash"], "pure");
        for test in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex_bytes(test[name].as_str().unwrap()).unwrap();
            let (pk, message, ctx, sig) = (
                field("pk"),
                field("message"),
                field("context"),
                field("signature"),
            );
            let expected = test["testPassed"].as_bool().unwrap();
            let pubk = MlDsa65PublicKey::from_bytes(&pk).unwrap();
            let signature = MlDsa65Signature::from_bytes(&sig).unwrap();
            assert_eq!(
                pubk.verify_with_context(&message, &ctx, &signature),
                expected,
                "ACVP tcId {}",
                test["tcId"]
            );
            if ctx.is_empty() {
                assert_eq!(pubk.verify(&message, &signature), expected);
                check("ACVP", &pk, &message, &sig, Some(expected));
            }
            count += 1;
        }
    }
    assert_eq!(count, 15);
}

/// Wycheproof ML-DSA-65 verification vectors. See the file's `selection` field for what was
/// kept. Wrong-length keys and signatures cannot be built at all.
#[test]
fn wycheproof_verify_vectors() {
    let file: Value =
        serde_json::from_str(include_str!("testdata/ml_dsa_65_wycheproof_verify.json")).unwrap();
    let mut count = 0;
    for group in file["testGroups"].as_array().unwrap() {
        let pk = hex_bytes(group["publicKey"].as_str().unwrap()).unwrap();
        for test in group["tests"].as_array().unwrap() {
            let field = |name: &str| hex_bytes(test[name].as_str().unwrap_or("")).unwrap();
            let (message, ctx, sig) = (field("msg"), field("ctx"), field("sig"));
            let case = format!("Wycheproof tcId {} ({})", test["tcId"], test["comment"]);
            let expected = match test["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                other => panic!("{case}: unexpected result {other}"),
            };
            let verified = match (
                MlDsa65PublicKey::from_bytes(&pk),
                MlDsa65Signature::from_bytes(&sig),
            ) {
                (Some(pubk), Some(signature)) => {
                    let verified = pubk.verify_with_context(&message, &ctx, &signature);
                    if ctx.is_empty() {
                        assert_eq!(pubk.verify(&message, &signature), verified, "{case}");
                    }
                    verified
                }
                _ => false,
            };
            assert_eq!(verified, expected, "{case}");
            if ctx.is_empty() {
                check(&case, &pk, &message, &sig, Some(expected));
            }
            count += 1;
        }
    }
    assert_eq!(count, file["numberOfTests"].as_u64().unwrap());
}

/// Every single-bit change of a signature and of a public key, wrong lengths, and
/// non-canonical encodings, checked against `aws-lc-rs`. All must be rejected by both.
#[test]
fn differential_mutations() {
    let privk = MlDsa65PrivateKey::from_seed(&test_seed(6));
    let pk = MlDsa65PublicKey::from_private(&privk).to_bytes();
    let message = b"differential";
    for signature in [
        sign_deterministic(&privk, message),
        privk.sign(message).unwrap(),
    ] {
        let sig = signature.to_bytes();
        check("valid", &pk, message, &sig, Some(true));
        for bit in 0..ML_DSA_65_SIGNATURE_LENGTH * 8 {
            let mut s = sig;
            s[bit / 8] ^= 1 << (bit % 8);
            check("signature bit flip", &pk, message, &s, Some(false));
        }
        check(
            "signature truncated",
            &pk,
            message,
            &sig[..sig.len() - 1],
            Some(false),
        );
        let mut long = sig.to_vec();
        long.push(0);
        check(
            "signature with a trailing byte",
            &pk,
            message,
            &long,
            Some(false),
        );
        let mut s = sig;
        s[..LAMBDA_BYTES].fill(0);
        check("c~ zeroed", &pk, message, &s, Some(false));
        let mut s = sig;
        s[LAMBDA_BYTES..HINT_START].fill(0xff);
        check("z all ones", &pk, message, &s, Some(false));
        for (case, s) in hint_mutations(&sig) {
            check(case, &pk, message, &s, Some(false));
        }
    }

    let sig = sign_deterministic(&privk, message).to_bytes();
    for bit in 0..ML_DSA_65_PUBLIC_KEY_LENGTH * 8 {
        let mut p = pk;
        p[bit / 8] ^= 1 << (bit % 8);
        check("public key bit flip", &p, message, &sig, Some(false));
    }
    check(
        "public key truncated",
        &pk[..pk.len() - 1],
        message,
        &sig,
        Some(false),
    );
    let mut long = pk.to_vec();
    long.push(0);
    check(
        "public key with a trailing byte",
        &long,
        message,
        &sig,
        Some(false),
    );
    check(
        "all-zero public key",
        &[0; ML_DSA_65_PUBLIC_KEY_LENGTH],
        message,
        &sig,
        Some(false),
    );
    check("message changed", &pk, b"differentiaL", &sig, Some(false));
    check("message empty", &pk, b"", &sig, Some(false));
}

/// Non-canonical hint encodings of many signatures. Signatures with more hints exercise the
/// swapped and repeated index cases, which need two hints in one polynomial.
#[test]
fn differential_hint_encodings() {
    let mut swapped = 0;
    for i in 0..200u32 {
        let privk = MlDsa65PrivateKey::from_seed(&test_seed(1000 + i));
        let pk = MlDsa65PublicKey::from_private(&privk).to_bytes();
        let message = i.to_be_bytes();
        let sig = sign_deterministic(&privk, &message).to_bytes();
        check("valid", &pk, &message, &sig, Some(true));
        for (case, s) in hint_mutations(&sig) {
            swapped += usize::from(case == "hint: two indices swapped");
            check(case, &pk, &message, &s, Some(false));
        }
    }
    assert!(
        swapped > 100,
        "too few signatures with two hints in a polynomial: {swapped}"
    );
}

proptest! {
    #[tag(t_prop)]
    #[test]
    fn differential_valid(seed in any::<[u8; 32]>(), message in prop::collection::vec(any::<u8>(), 0..128)) {
        let privk = MlDsa65PrivateKey::from_seed(&seed);
        let pk = MlDsa65PublicKey::from_private(&privk).to_bytes();
        let sig = privk.sign(&message).unwrap().to_bytes();
        check("valid", &pk, &message, &sig, Some(true));
        let theirs = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        prop_assert_eq!(&pk[..], theirs.public_key().as_ref());
    }

    #[tag(t_prop)]
    #[test]
    fn differential_mutated(
        seed in any::<[u8; 32]>(),
        message in prop::collection::vec(any::<u8>(), 0..64),
        sig_edits in prop::collection::vec((0..ML_DSA_65_SIGNATURE_LENGTH, 1..=u8::MAX), 0..4),
        pk_edits in prop::collection::vec((0..ML_DSA_65_PUBLIC_KEY_LENGTH, 1..=u8::MAX), 0..2),
        sig_len in prop_oneof![Just(ML_DSA_65_SIGNATURE_LENGTH), 0..ML_DSA_65_SIGNATURE_LENGTH + 8],
    ) {
        let privk = MlDsa65PrivateKey::from_seed(&seed);
        let original_pk = MlDsa65PublicKey::from_private(&privk).to_bytes();
        let original_sig = privk.sign(&message).unwrap().to_bytes().to_vec();
        let (mut pk, mut sig) = (original_pk, original_sig.clone());
        for (pos, mask) in &sig_edits {
            sig[*pos] ^= mask;
        }
        for (pos, mask) in &pk_edits {
            pk[*pos] ^= mask;
        }
        sig.resize(sig_len, 0);
        // Two edits at one position can cancel out and leave the inputs as they were.
        let unchanged = sig == original_sig && pk == original_pk;
        check("mutated", &pk, &message, &sig, Some(unchanged));
    }
}
