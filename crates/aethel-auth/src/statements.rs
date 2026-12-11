//! Succession and revocation: how an identity ends, and how it continues.
//!
//! Both are **statements**, not enforcement. This crate checks that a
//! statement is genuine and says what it says. Acting on it is the relying
//! party's job, because only the relying party holds the directory that maps
//! keys to accounts. The same split as delegation's cumulative bounds.
//!
//! # The asymmetry that makes the model work
//!
//! Revocation only ever *removes* authority. Succession only ever *transfers*
//! it, and only the outgoing key can sign one.
//!
//! That is why an operator can safely hold revocation and epoch powers: the
//! dangerous direction is granting, and nothing here grants. An operator who
//! could name a successor could take over any account, so no such path exists
//! and none may be added later as a convenience.
//!
//! **The consequence, stated plainly: no operator can rotate a lost key.**
//! Recovery is HTSS social recovery, holder-controlled, or the relationship
//! ends. See [`crate::statements::Succession`].
//!
//! # Succession is a link, and under D4 a contained one
//!
//! A succession record names two identities, so anyone holding it can connect
//! them. The product spec calls this "not acceptable for a person", written
//! when a holder had one identity presented everywhere. Under the
//! per-relying-party model that is too strong: a succession record links two
//! per-RP identities **at a verifier that already knows both of them**, so a
//! person rotating their key at one service is the ordinary case.
//!
//! What remains true, and is the sharper warning:
//!
//! - A succession record must never be published anywhere the issuing relying
//!   party is not. It is not a broadcast.
//! - A holder who reuses one identity across services and *then* rotates it
//!   produces a single record that joins everything it touched.

use crate::algorithm::{check_key, verify_signature, Algorithm};
use crate::delegation::Delegation;
use crate::error::AuthError;
use crate::proof::push_len_prefixed;
use crate::purposes::{AUTH_DELEGATION_REVOCATION_V1, AUTH_REVOCATION_V1, AUTH_SUCCESSION_V1};

/// Who ended an identity's authority.
///
/// Kept distinct for two reasons, neither of which is record-keeping for the
/// relying party.
///
/// **The holder needs to know which happened.** "My access ended" and "someone
/// else ended my access" are different facts, and the person they matter most
/// to is the one whose key it was. A statement that cannot say which is
/// withholding something from its subject.
///
/// **A statement that does not bind it is malleable.** If `by` sat outside the
/// signature, whoever relayed a self-revocation could re-present it as an
/// administrative act, or the reverse. That is a correctness property, not a
/// reporting one.
///
/// This crate builds nothing that accumulates a history *about* a holder for
/// an operator's benefit. A revocation is a statement its subject can read and
/// verify, not an entry in someone's ledger.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedBy {
    /// The identity revoked itself. Signed by the key being revoked.
    Holder,
    /// An authority revoked it. Signed by the authority's own key.
    ///
    /// Safe for an operator to hold: this removes authority and cannot grant
    /// any.
    Authority,
}

/// A signed statement that an identity's authority has ended.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    /// The signer's algorithm. Signed: it is the first byte of
    /// [`Revocation::signing_input`].
    pub alg: Algorithm,
    /// The key whose authority is ending: 1,952 or 2,017 bytes. Revoking it
    /// ends the authority of its ML-DSA half, so the pure and the hybrid form
    /// of one identity are both refused afterwards.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub subject_key: Vec<u8>,
    /// The key that signed this statement, 1,952 bytes for `ML-DSA-65` or
    /// 2,017 for `ML-DSA-65-ES256`, to match `alg`. Equal to `subject_key` for
    /// [`RevokedBy::Holder`], the authority's key otherwise.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub signer_key: Vec<u8>,
    /// Who did it.
    pub by: RevokedBy,
    /// The relying party this applies at. A revocation is not a broadcast.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub audience: Vec<u8>,
    /// Unix seconds the statement was made.
    pub issued_at: u64,
    /// Signature by `signer_key` in the algorithm `alg` names, under
    /// `AUTH_REVOCATION_V1`.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub signature: Vec<u8>,
}

impl Revocation {
    /// The exact bytes the signature covers.
    ///
    /// `by` is inside the signed input. Without it, a holder's
    /// self-revocation could be re-presented as an authority action, or the
    /// reverse, by whoever relays it.
    ///
    /// Starts with the `alg` byte.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.audience.len());
        out.push(self.alg.byte());
        push_len_prefixed(&mut out, &self.subject_key);
        push_len_prefixed(&mut out, &self.audience);
        out.push(match self.by {
            RevokedBy::Holder => 0,
            RevokedBy::Authority => 1,
        });
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out
    }
}

/// A signed statement naming the key that continues an identity's authority.
///
/// Only the **outgoing** key can sign one. That is the whole security
/// property: it makes rotation something a holder does and an operator
/// cannot.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Succession {
    /// The signer's algorithm. Signed: it is the first byte of
    /// [`Succession::signing_input`].
    pub alg: Algorithm,
    /// The key standing down. Signs this statement: 1,952 bytes for
    /// `ML-DSA-65`, 2,017 for `ML-DSA-65-ES256`, to match `alg`.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub from_key: Vec<u8>,
    /// The key taking over: a pure (1,952 bytes) or a hybrid (2,017 bytes)
    /// key. It may be the other form of the same identity, which is how a
    /// pure key upgrades to a hybrid one.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub to_key: Vec<u8>,
    /// The relying party this applies at, and only there.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub audience: Vec<u8>,
    /// Unix seconds.
    pub issued_at: u64,
    /// Signature by `from_key` in the algorithm `alg` names, under
    /// `AUTH_SUCCESSION_V1`.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub signature: Vec<u8>,
}

impl Succession {
    /// The exact bytes the signature covers.
    ///
    /// Both keys are inside it. The outgoing key is the one verified against,
    /// so it is bound implicitly, but including it explicitly costs little and
    /// makes a transcript self-describing. The incoming key must be bound or
    /// anyone relaying the statement could substitute themselves as successor.
    /// Starts with the `alg` byte.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.audience.len());
        out.push(self.alg.byte());
        push_len_prefixed(&mut out, &self.from_key);
        push_len_prefixed(&mut out, &self.to_key);
        push_len_prefixed(&mut out, &self.audience);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out
    }
}

/// Check that a revocation is genuine and for this relying party.
///
/// For [`RevokedBy::Holder`] the signer must *be* the subject: a holder can
/// only revoke themselves. For [`RevokedBy::Authority`] the caller supplies
/// the authority keys it recognises, and the signer must be one of them.
///
/// An empty `authority_keys` means this relying party recognises no authority,
/// so every authority revocation is refused. That is the safe reading of
/// silence, consistent with delegation: absence grants nothing. Authority keys
/// are compared by exact bytes.
///
/// The subject key must be 1,952 or 2,017 bytes, and the signer key the length
/// its `alg` implies, else [`AuthError::Malformed`]. With `require_hybrid`, a
/// revocation signed `ML-DSA-65` is refused with
/// [`AuthError::AlgorithmNotAccepted`].
pub fn verify_revocation(
    revocation: &Revocation,
    expected_audience: &[u8],
    authority_keys: &[Vec<u8>],
    require_hybrid: bool,
) -> Result<(), AuthError> {
    if revocation.signature.is_empty() || revocation.audience.is_empty() {
        return Err(AuthError::Malformed);
    }
    check_key(&revocation.subject_key)?;
    if revocation.signer_key.len() != revocation.alg.key_len() {
        return Err(AuthError::Malformed);
    }

    if revocation.audience != expected_audience {
        return Err(AuthError::AudienceMismatch);
    }

    match revocation.by {
        RevokedBy::Holder => {
            if revocation.signer_key != revocation.subject_key {
                return Err(AuthError::NotAuthorised);
            }
        }
        RevokedBy::Authority => {
            if !authority_keys.contains(&revocation.signer_key) {
                return Err(AuthError::NotAuthorised);
            }
        }
    }

    verify_signature(
        revocation.alg,
        require_hybrid,
        &revocation.signer_key,
        AUTH_REVOCATION_V1,
        &revocation.signing_input(),
        &revocation.signature,
    )
}

/// Check that a succession is genuine and signed by the key standing down.
///
/// There is deliberately no parameter by which an operator could authorise
/// this. If the outgoing key cannot sign, there is no succession.
///
/// Both keys must be 1,952 or 2,017 bytes, and the outgoing key the length its
/// `alg` implies. A pure key and a hybrid key of one identity are different
/// keys here, so a pure key can name its hybrid form as successor. With
/// `require_hybrid`, a succession signed `ML-DSA-65` is refused with
/// [`AuthError::AlgorithmNotAccepted`].
pub fn verify_succession(
    succession: &Succession,
    expected_audience: &[u8],
    require_hybrid: bool,
) -> Result<(), AuthError> {
    if succession.signature.is_empty() || succession.audience.is_empty() {
        return Err(AuthError::Malformed);
    }
    check_key(&succession.to_key)?;
    if succession.from_key.len() != succession.alg.key_len() {
        return Err(AuthError::Malformed);
    }

    if succession.audience != expected_audience {
        return Err(AuthError::AudienceMismatch);
    }

    // A key succeeding itself is not a rotation, and accepting it would let a
    // replayed record look like a fresh one forever.
    if succession.from_key == succession.to_key {
        return Err(AuthError::Malformed);
    }

    verify_signature(
        succession.alg,
        require_hybrid,
        &succession.from_key,
        AUTH_SUCCESSION_V1,
        &succession.signing_input(),
        &succession.signature,
    )
}

/// Verify a succession and return the key it retires.
///
/// After a succession the outgoing key must stop acting at this relying
/// party: put the returned key in the set you pass to [`crate::authorise`] and
/// [`crate::check_approval`] as `revoked`. Until you do, the old key still
/// approves under the delegations it signed, and the successor cannot (they
/// name the old key as principal), so the principal re-delegates from the new
/// key. Revoking the old key refuses its ML-DSA half in either form, so a
/// pure key that named its own hybrid form as successor is retired in both.
pub fn retired_key(
    succession: &Succession,
    expected_audience: &[u8],
    require_hybrid: bool,
) -> Result<Vec<u8>, AuthError> {
    verify_succession(succession, expected_audience, require_hybrid)?;
    Ok(succession.from_key.clone())
}

/// A signed statement that one delegation has ended.
///
/// Ends a single [`Delegation`] and leaves every other delegation of the same
/// principal standing, which a key [`Revocation`] cannot do. The relying party
/// verifies it with [`verify_delegation_revocation`], then adds the
/// delegation's id to the set it passes to [`crate::authorise`] and
/// [`crate::check_approval`] as `revoked_delegations`
/// ([`crate::RevokedDelegations`]).
///
/// Only the delegation's **principal** can sign one. Like every revocation
/// here it only ever removes authority, so there is no path by which it
/// grants any.
///
/// Signed under its own purpose,
/// [`AUTH_DELEGATION_REVOCATION_V1`],
/// so it can never be read as a key [`Revocation`], or the reverse.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRevocation {
    /// The signer's algorithm. Signed: it is the first byte of
    /// [`DelegationRevocation::signing_input`].
    pub alg: Algorithm,
    /// The key that signs this statement: the delegation's principal, 1,952
    /// bytes for `ML-DSA-65` or 2,017 for `ML-DSA-65-ES256`, to match `alg`.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub principal_key: Vec<u8>,
    /// The relying party this applies at. A revocation is not a broadcast.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub audience: Vec<u8>,
    /// [`Delegation::id`] of the delegation being ended.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::array32"))]
    pub delegation_id: [u8; 32],
    /// Unix seconds the statement was made. Informational: there is no time
    /// cutoff, and a revocation holds from the moment a relying party accepts
    /// it.
    pub issued_at: u64,
    /// Signature by `principal_key` in the algorithm `alg` names, under
    /// [`AUTH_DELEGATION_REVOCATION_V1`].
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub signature: Vec<u8>,
}

impl DelegationRevocation {
    /// The exact bytes the signature covers: the `alg` byte, the audience and
    /// the delegation id, each length-prefixed, then `issued_at`. The signer's
    /// own key is bound by verification, as in [`Revocation`].
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.audience.len());
        out.push(self.alg.byte());
        push_len_prefixed(&mut out, &self.audience);
        push_len_prefixed(&mut out, &self.delegation_id);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out
    }
}

/// Check that a revocation of one delegation is genuine, for this relying
/// party, and signed by that delegation's principal.
///
/// Checks, in this order: no field is empty; the revocation's audience, the
/// relying party's `expected_audience` and the delegation's audience all agree
/// ([`AuthError::AudienceMismatch`]); the revocation names this delegation by
/// id and is signed by its principal ([`AuthError::NotAuthorised`]); and the
/// signature, under its own purpose ([`AuthError::BadSignature`]).
///
/// There is **no time cutoff**, and the delegation need not be live: once a
/// relying party accepts a revocation it holds from then on, including for a
/// delegation that has since expired.
///
/// A delegate, an authority and an approver cannot revoke a delegation: only
/// the principal's key passes the third check, and it is compared by exact
/// bytes: the pure form of a hybrid principal is not that principal here.
/// After this returns `Ok`, put `delegation.id()` in the set passed as
/// `revoked_delegations`. With `require_hybrid`, a revocation signed
/// `ML-DSA-65` is refused with [`AuthError::AlgorithmNotAccepted`]; the
/// delegation itself is not re-verified here.
pub fn verify_delegation_revocation(
    rev: &DelegationRevocation,
    delegation: &Delegation,
    expected_audience: &[u8],
    require_hybrid: bool,
) -> Result<(), AuthError> {
    if rev.audience.is_empty() || rev.signature.is_empty() {
        return Err(AuthError::Malformed);
    }
    if rev.principal_key.len() != rev.alg.key_len() {
        return Err(AuthError::Malformed);
    }

    if rev.audience != expected_audience || delegation.audience != expected_audience {
        return Err(AuthError::AudienceMismatch);
    }

    if rev.delegation_id != delegation.id() || rev.principal_key != delegation.principal_key {
        return Err(AuthError::NotAuthorised);
    }

    verify_signature(
        rev.alg,
        require_hybrid,
        &rev.principal_key,
        AUTH_DELEGATION_REVOCATION_V1,
        &rev.signing_input(),
        &rev.signature,
    )
}
