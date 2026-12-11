//! The two signature algorithms a statement may be signed with, and the one
//! place they are verified.
//!
//! # Two algorithms, nothing else, ever
//!
//! | `alg` byte | JOSE name | Signer key | Signature |
//! |---|---|---|---|
//! | `0x01` | `ML-DSA-65` | 1,952 bytes | pure ML-DSA-65 |
//! | `0x02` | `ML-DSA-65-ES256` | 2,017 bytes | composite (hybrid) |
//!
//! `ML-DSA-65-ES256` is `draft-ietf-jose-pq-composite-sigs-07` over RFC 10073,
//! reached through `aethel-core`'s `Identity::sign_composite_with_purpose` and
//! `verify_composite_with_purpose`. Its public key is the identity's own
//! ML-DSA-65 public key (1,952 bytes) followed by an uncompressed P-256 point
//! (65 bytes). Both halves must verify, and an ECDSA half in high-S form is
//! refused, so a signature has one accepted encoding.
//!
//! The algorithm is **named inside every statement and signed**: it is the
//! first byte of each statement's `signing_input()`. A verifier never infers
//! it from a key length or a signature length, and no value other than the two
//! above is accepted: not `none`, not an HMAC, not a classical-only signature.
//!
//! # The `hybrid` feature
//!
//! `ML-DSA-65-ES256` is signed and verified only with the `hybrid` feature, off
//! by default. Without it the name still parses, and a statement that carries it
//! is refused with [`AuthError::AlgorithmNotAccepted`].
//!
//! # Keys
//!
//! A key inside a statement (a delegate, an approver, a succession target, a
//! revoked key) is exactly [`ML_DSA_65_KEY_LEN`] or [`ES256_COMPOSITE_KEY_LEN`]
//! bytes. Identity is the exact bytes: a pure key and a hybrid key that share
//! an ML-DSA half are two different principals for a principal set or an
//! approver list. **Revocation is the exception**, because a hybrid key's
//! ML-DSA half can sign pure statements on its own: a revoked key refuses
//! every key whose first 1,952 bytes equal its own. See [`MlDsaHalf`] and
//! [`crate::RevokedKeys`].

use aethel_core::signing::verify_with_purpose;
#[cfg(feature = "hybrid")]
use aethel_core::signing::{verify_composite_with_purpose, VerifyError};

use crate::error::AuthError;

/// Length of an ML-DSA-65 public key, and of the ML-DSA half of a hybrid key.
pub const ML_DSA_65_KEY_LEN: usize = 1_952;

/// Length of an `ML-DSA-65-ES256` public key: the 1,952-byte ML-DSA-65 key,
/// then the 65-byte uncompressed P-256 point.
pub const ES256_COMPOSITE_KEY_LEN: usize = 2_017;

/// The signature algorithm of a statement's signer.
///
/// On the wire it is the `alg` byte (`0x01`, `0x02`); in JSON it is the `"alg"`
/// member (`"ML-DSA-65"`, `"ML-DSA-65-ES256"`). Anything else is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// Pure ML-DSA-65. Byte `0x01`.
    MlDsa65,
    /// `ML-DSA-65-ES256`, the hybrid composite. Byte `0x02`.
    MlDsa65Es256,
}

impl Algorithm {
    /// The wire byte: `0x01` or `0x02`.
    pub const fn byte(self) -> u8 {
        match self {
            Algorithm::MlDsa65 => 0x01,
            Algorithm::MlDsa65Es256 => 0x02,
        }
    }

    /// The algorithm for a wire byte, or `None` for any other value.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Algorithm::MlDsa65),
            0x02 => Some(Algorithm::MlDsa65Es256),
            _ => None,
        }
    }

    /// The JOSE name: `"ML-DSA-65"` or `"ML-DSA-65-ES256"`.
    pub const fn name(self) -> &'static str {
        match self {
            Algorithm::MlDsa65 => "ML-DSA-65",
            Algorithm::MlDsa65Es256 => "ML-DSA-65-ES256",
        }
    }

    /// The algorithm for a JOSE name, or `None` for any other text. Case
    /// matters: `"ml-dsa-65"` is not accepted.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ML-DSA-65" => Some(Algorithm::MlDsa65),
            "ML-DSA-65-ES256" => Some(Algorithm::MlDsa65Es256),
            _ => None,
        }
    }

    /// The exact length of a signer key for this algorithm.
    pub const fn key_len(self) -> usize {
        match self {
            Algorithm::MlDsa65 => ML_DSA_65_KEY_LEN,
            Algorithm::MlDsa65Es256 => ES256_COMPOSITE_KEY_LEN,
        }
    }

    /// Whether this is the hybrid algorithm.
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Algorithm::MlDsa65Es256)
    }
}

/// The first 1,952 bytes of a key, or all of it when it is shorter. A plain
/// slice helper for callers; **revocation does not use it**: it is asked about
/// an [`MlDsaHalf`], which cannot be built from a key of any other length.
pub fn ml_dsa_half(key: &[u8]) -> &[u8] {
    &key[..key.len().min(ML_DSA_65_KEY_LEN)]
}

/// The ML-DSA-65 half of a key: exactly 1,952 bytes, the whole of a pure key
/// or the first part of a hybrid one. This is what [`crate::RevokedKeys`] is
/// asked about.
///
/// It can be built only inside this crate, and only from a key of exactly
/// 1,952 or 2,017 bytes, so a revocation check never sees a truncated or
/// padded value. A store of revoked keys answers with
/// [`MlDsaHalf::matches`] (it holds whole keys, of either form) or compares
/// [`MlDsaHalf::as_bytes`] (it holds halves).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlDsaHalf<'a>(&'a [u8]);

impl<'a> MlDsaHalf<'a> {
    /// The half of `key`, or `None` unless `key` is exactly 1,952 or 2,017
    /// bytes.
    pub(crate) fn of(key: &'a [u8]) -> Option<Self> {
        if is_valid_key_len(key) {
            Some(MlDsaHalf(&key[..ML_DSA_65_KEY_LEN]))
        } else {
            None
        }
    }

    /// The 1,952 bytes.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// Whether `stored_key` has this half: it is exactly 1,952 or 2,017 bytes
    /// and its first 1,952 bytes equal it. A stored key of any other length
    /// never matches.
    pub fn matches(&self, stored_key: &[u8]) -> bool {
        is_valid_key_len(stored_key) && stored_key[..ML_DSA_65_KEY_LEN] == *self.0
    }
}

/// Whether `key` has a length a key inside a statement may have: exactly
/// [`ML_DSA_65_KEY_LEN`] or [`ES256_COMPOSITE_KEY_LEN`] bytes.
pub(crate) fn is_valid_key_len(key: &[u8]) -> bool {
    key.len() == ML_DSA_65_KEY_LEN || key.len() == ES256_COMPOSITE_KEY_LEN
}

/// Refuse a key of any other length with [`AuthError::Malformed`].
pub(crate) fn check_key(key: &[u8]) -> Result<(), AuthError> {
    if is_valid_key_len(key) {
        Ok(())
    } else {
        Err(AuthError::Malformed)
    }
}

/// Verify one statement's signature, the single place any signature is
/// checked.
///
/// In this order, each refusal before the next costs anything:
/// 1. `require_hybrid` and the statement says `ML-DSA-65`:
///    [`AuthError::AlgorithmNotAccepted`].
/// 2. The signer key is not exactly the length `alg` implies:
///    [`AuthError::Malformed`].
/// 3. The signature, with the purpose, under the algorithm the statement
///    names. A key that cannot be read is [`AuthError::Malformed`]; a
///    signature that does not verify, in any way, is
///    [`AuthError::BadSignature`].
pub(crate) fn verify_signature(
    alg: Algorithm,
    require_hybrid: bool,
    signer_key: &[u8],
    purpose: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), AuthError> {
    if require_hybrid && !alg.is_hybrid() {
        return Err(AuthError::AlgorithmNotAccepted);
    }
    if signer_key.len() != alg.key_len() {
        return Err(AuthError::Malformed);
    }
    match alg {
        Algorithm::MlDsa65 => {
            let verified = verify_with_purpose(signer_key, purpose, message, signature)
                .map_err(|_| AuthError::Malformed)?;
            if verified {
                Ok(())
            } else {
                Err(AuthError::BadSignature)
            }
        }
        // A build without `hybrid` cannot check the ECDSA half, so it refuses
        // the statement: checking the ML-DSA half alone would be a downgrade.
        #[cfg(not(feature = "hybrid"))]
        Algorithm::MlDsa65Es256 => Err(AuthError::AlgorithmNotAccepted),
        #[cfg(feature = "hybrid")]
        Algorithm::MlDsa65Es256 => {
            match verify_composite_with_purpose(signer_key, purpose, message, signature) {
                Ok(()) => Ok(()),
                Err(VerifyError::InvalidPublicKey) => Err(AuthError::Malformed),
                Err(_) => Err(AuthError::BadSignature),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A half can be built from exactly the two key lengths and no other, and
    /// is always 1,952 bytes.
    #[test]
    fn a_half_is_built_only_from_a_valid_key_length() {
        for len in [0usize, 1, 1_951, 1_953, 2_016, 2_018, 4_000] {
            assert!(MlDsaHalf::of(&vec![1u8; len]).is_none(), "{len}");
        }
        for len in [ML_DSA_65_KEY_LEN, ES256_COMPOSITE_KEY_LEN] {
            let key = vec![1u8; len];
            let half = MlDsaHalf::of(&key).expect("valid length");
            assert_eq!(half.as_bytes().len(), ML_DSA_65_KEY_LEN);
        }
    }

    #[test]
    fn matches_needs_the_prefix_and_a_valid_length() {
        let mut hybrid = vec![5u8; ES256_COMPOSITE_KEY_LEN];
        let half = MlDsaHalf::of(&hybrid).unwrap().as_bytes().to_vec();
        let h = MlDsaHalf::of(&half).unwrap();
        assert!(h.matches(&hybrid));
        assert!(h.matches(&half));
        // A different first byte, or a different byte in the P-256 part (which
        // the half does not cover).
        let mut other = hybrid.clone();
        other[0] ^= 1;
        assert!(!h.matches(&other));
        hybrid[ES256_COMPOSITE_KEY_LEN - 1] ^= 1;
        assert!(h.matches(&hybrid));
        // Prefix with a bad length.
        assert!(!h.matches(&hybrid[..ML_DSA_65_KEY_LEN + 3]));
        assert!(!h.matches(&half[..ML_DSA_65_KEY_LEN - 1]));
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use super::Algorithm;
    use serde::de::{self, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    impl Serialize for Algorithm {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(self.name())
        }
    }

    struct AlgVisitor;

    impl Visitor<'_> for AlgVisitor {
        type Value = Algorithm;

        fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("\"ML-DSA-65\" or \"ML-DSA-65-ES256\"")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Algorithm, E> {
            Algorithm::from_name(v).ok_or_else(|| E::custom("unsupported signature algorithm"))
        }
    }

    impl<'de> Deserialize<'de> for Algorithm {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_str(AlgVisitor)
        }
    }
}
