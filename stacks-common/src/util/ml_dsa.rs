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

//! ML-DSA-65 (FIPS 204) keys and signatures, implemented with the pure-Rust `ml-dsa` crate,
//! for post-quantum signer signatures. ML-DSA-65 is security category 3: these signatures are
//! meant to gate block acceptance, and the margin over ML-DSA-44 (category 2) costs about 0.9 kB
//! per signature.
//!
//! Every signature uses the empty FIPS 204 context string. Domain separation is in the signed
//! message instead (see [`signed_message_digest`]), so that any signing device or service can
//! produce the signature, including those whose signing call takes no context string.

use std::io::{Read, Write};

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature, VerifyingKey};
use sha2::{Digest, Sha512_256};
use zeroize::Zeroize as _;
#[cfg(feature = "rand")]
use zeroize::Zeroizing;

use crate::codec::{read_next, write_next, Error as CodecError, StacksMessageCodec};
use crate::util::hash::{to_hex, Sha512Trunc256Sum};

/// Length of an encoded ML-DSA-65 public key.
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1952;

/// Length of an encoded ML-DSA-65 signature.
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = 3309;

/// Length of the seed an ML-DSA private key is derived from (FIPS 204 `ξ`).
pub const ML_DSA_SEED_LENGTH: usize = 32;

define_u8_enum!(
/// The post-quantum signature scheme of a key or signature, encoded as one byte so that a
/// decoder knows the length of what follows. A decoder refuses any other value.
PqSignatureScheme {
    /// ML-DSA-65 (FIPS 204, security category 3): 1,952-byte public keys and 3,309-byte
    /// signatures. It is the first scheme, so it takes the first value; a later scheme gets a
    /// new value and its own key and signature types.
    MlDsa65 = 1
});

impl StacksMessageCodec for PqSignatureScheme {
    fn consensus_serialize<W: Write>(&self, fd: &mut W) -> Result<(), CodecError> {
        write_next(fd, &self.to_u8())
    }

    fn consensus_deserialize<R: Read>(fd: &mut R) -> Result<Self, CodecError> {
        let byte: u8 = read_next(fd)?;
        Self::from_u8(byte).ok_or_else(|| {
            CodecError::DeserializeError(format!("Unknown post-quantum signature scheme: {byte}"))
        })
    }
}

/// An encoded ML-DSA-65 public key. Every 1,952-byte string decodes to a key (FIPS 204
/// `pkDecode` has no failure case), so the length is the only check.
///
/// The macros below take the length as a literal because `impl_byte_array_newtype!` matches on
/// it. The conversions to and from `ml-dsa`'s fixed-size arrays only compile if the lengths
/// agree with the parameter set.
pub struct MlDsa65PublicKey(pub [u8; ML_DSA_65_PUBLIC_KEY_LENGTH]);
impl_array_newtype!(MlDsa65PublicKey, u8, 1952);
impl_byte_array_newtype!(MlDsa65PublicKey, u8, 1952);
impl_byte_array_serde!(MlDsa65PublicKey);
crate::impl_byte_array_message_codec!(MlDsa65PublicKey, ML_DSA_65_PUBLIC_KEY_LENGTH);

/// An encoded ML-DSA-65 signature. Only its length is checked when it is built or decoded: a
/// signature whose contents are malformed (a bad hint encoding, `z` out of range) is decoded
/// and then fails [`MlDsa65PublicKey::verify`], like any other invalid signature.
pub struct MlDsa65Signature(pub [u8; ML_DSA_65_SIGNATURE_LENGTH]);
impl_array_newtype!(MlDsa65Signature, u8, 3309);
impl_byte_array_newtype!(MlDsa65Signature, u8, 3309);
impl_byte_array_serde!(MlDsa65Signature);
crate::impl_byte_array_message_codec!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LENGTH);

/// Number of leading bytes that `Debug` prints for a public key or signature.
const DEBUG_PREFIX_BYTES: usize = 8;

/// Write `name(<first DEBUG_PREFIX_BYTES bytes in hex>…)`.
fn fmt_debug_prefix(name: &str, bytes: &[u8], f: &mut std::fmt::Formatter) -> std::fmt::Result {
    let prefix = bytes.get(..DEBUG_PREFIX_BYTES).unwrap_or(bytes);
    write!(f, "{name}({}…)", to_hex(prefix))
}

/// `Debug` prints only the first bytes: the full key is 3,904 hex characters, and structures
/// that hold keys and signatures are logged with `{:?}`. `Display`, `to_hex`, and serde give
/// the full encoding.
impl std::fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        fmt_debug_prefix("MlDsa65PublicKey", &self.0, f)
    }
}

/// `Debug` prints only the first bytes: the full signature is 6,618 hex characters, and
/// structures that hold signatures are logged with `{:?}`. `Display`, `to_hex`, and serde give
/// the full encoding.
impl std::fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        fmt_debug_prefix("MlDsa65Signature", &self.0, f)
    }
}

impl MlDsa65PublicKey {
    /// The public key of `privk`.
    pub fn from_private(privk: &MlDsa65PrivateKey) -> MlDsa65PublicKey {
        MlDsa65PublicKey(privk.key.verifying_key().encode().into())
    }

    /// Verify `signature` over `message` with the empty context string (FIPS 204 `ML-DSA.Verify`).
    /// Returns false for any signature that does not verify, malformed ones included; never
    /// panics.
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        self.verify_with_context(message, &[], signature)
    }

    /// `ML-DSA.Verify` with a context string. Only the tests use a non-empty one.
    fn verify_with_context(
        &self,
        message: &[u8],
        ctx: &[u8],
        signature: &MlDsa65Signature,
    ) -> bool {
        let encoded_key = EncodedVerifyingKey::<MlDsa65>::from(self.0);
        let key = VerifyingKey::<MlDsa65>::decode(&encoded_key);
        let Ok(signature) = Signature::<MlDsa65>::try_from(&signature.0[..]) else {
            return false;
        };
        key.verify_with_context(message, ctx, &signature)
    }
}

/// An ML-DSA-65 private key, derived from a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`).
/// The seed is not kept: whoever holds the seed holds the key. The expanded key this holds is
/// zeroized when it is dropped (copies a move leaves on the stack are not), the seed copies made
/// here are zeroized before returning, and `Debug` does not print the key.
#[derive(Debug, Clone)]
pub struct MlDsa65PrivateKey {
    key: ExpandedSigningKey<MlDsa65>,
}

impl MlDsa65PrivateKey {
    /// Derive the private key from its seed.
    pub fn from_seed(seed: &[u8; ML_DSA_SEED_LENGTH]) -> MlDsa65PrivateKey {
        let mut xi: Seed = (*seed).into();
        let key = ExpandedSigningKey::from_seed(&xi);
        xi.zeroize();
        MlDsa65PrivateKey { key }
    }

    /// Derive the private key from a seed given as a byte slice, which must be 32 bytes long.
    pub fn from_slice(seed: &[u8]) -> Result<MlDsa65PrivateKey, &'static str> {
        let seed: &[u8; ML_DSA_SEED_LENGTH] = seed
            .try_into()
            .map_err(|_| "Invalid ML-DSA seed: length must be 32 bytes")?;
        Ok(MlDsa65PrivateKey::from_seed(seed))
    }

    /// Generate a new private key from a random seed.
    #[cfg(feature = "rand")]
    pub fn random() -> MlDsa65PrivateKey {
        use rand::RngCore as _;
        let mut seed = Zeroizing::new([0u8; ML_DSA_SEED_LENGTH]);
        rand::thread_rng().fill_bytes(seed.as_mut());
        MlDsa65PrivateKey::from_seed(&seed)
    }

    /// Sign `message` with the empty context string, using hedged (randomized) signing: FIPS 204
    /// `ML-DSA.Sign` with fresh randomness for `rnd`, so that a fault or side channel in one
    /// signing run reveals less about the key than with deterministic signing.
    #[cfg(feature = "rand")]
    pub fn sign(&self, message: &[u8]) -> Result<MlDsa65Signature, &'static str> {
        let signature = self
            .key
            .sign_randomized(message, &[], &mut rng::ThreadRng(rand::thread_rng()))
            .map_err(|_| "Failed to sign message")?;
        Ok(MlDsa65Signature(signature.encode().into()))
    }
}

/// `ml-dsa` takes its randomness from a `rand_core` 0.10 generator; this crate uses `rand` 0.8.
#[cfg(feature = "rand")]
mod rng {
    use std::convert::Infallible;

    use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
    use rand::RngCore as _;

    /// `rand`'s thread-local CSPRNG, as a `rand_core` 0.10 generator.
    pub struct ThreadRng(pub rand::rngs::ThreadRng);

    impl TryRng for ThreadRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(self.0.next_u32())
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(self.0.next_u64())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            self.0.fill_bytes(dst);
            Ok(())
        }
    }

    impl TryCryptoRng for ThreadRng {}
}

/// What a post-quantum signature authenticates. Each domain has its own ASCII tag, so that a
/// signature made for one domain is never valid in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqSignedMessageDomain {
    /// A signer's acceptance of a Nakamoto block. The hash is the block's signer signature hash.
    BlockAcceptance,
}

impl PqSignedMessageDomain {
    /// The domain's tag. A tag is at most 255 bytes long, and is never changed once released:
    /// a new message layout gets a new tag.
    pub fn tag(&self) -> &'static [u8] {
        match self {
            PqSignedMessageDomain::BlockAcceptance => b"stacks-pq-block-acceptance-v1",
        }
    }
}

/// The message a post-quantum signature is made over:
/// `SHA-512/256(len(tag) || tag || chain_id || hash)`, where `len(tag)` is one byte and
/// `chain_id` is four bytes, big-endian. The length prefix keeps the encoding unambiguous for
/// tags of any length.
pub fn signed_message_digest(
    domain: PqSignedMessageDomain,
    chain_id: u32,
    hash: &Sha512Trunc256Sum,
) -> Sha512Trunc256Sum {
    let tag = domain.tag();
    let mut hasher = Sha512_256::new();
    hasher.update([tag.len() as u8]);
    hasher.update(tag);
    hasher.update(chain_id.to_be_bytes());
    hasher.update(hash.as_bytes());
    Sha512Trunc256Sum::from_hasher(hasher)
}

#[cfg(test)]
mod tests;
