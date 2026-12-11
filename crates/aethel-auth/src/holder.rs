//! Producing statements. The other half of this crate.
//!
//! Everything else here verifies. Nothing verified it until this module
//! existed, which meant a complete verifier that no client could talk to.
//!
//! # One holder, one relying party
//!
//! [`Holder`] binds an identity to an audience, and every statement it
//! produces is for that audience. That is not a convenience wrapper: it is how
//! the per-relying-party rule becomes the path of least resistance rather than
//! a paragraph someone is supposed to remember.
//!
//! ```ignore
//! let console = Holder::new_hybrid(&console_identity, &console_es256, "https://console.example.com");
//! let gateway = Holder::new_hybrid(&gateway_identity, &gateway_es256, "https://gateway.example.com");
//! ```
//!
//! Two identities, because no key should reach two relying parties. Reusing
//! one `Identity` for both `Holder`s compiles, and is the thing not to do: two
//! services that both see that key can join a holder's activity across them.
//! The type cannot prevent it, but it can make the correct shape the obvious
//! one.
//!
//! # Hybrid by default
//!
//! [`Holder::new`] takes the identity and a P-256 key and signs every
//! statement `ML-DSA-65-ES256`: the identity's own ML-DSA-65 key plus that
//! P-256 key, both of which a verifier checks. Its public key is the 2,017-byte
//! hybrid key. [`Holder::new`] signs pure `ML-DSA-65` and its
//! public key is the 1,952-byte one. The two forms of one identity are
//! different keys to a relying party's principal set and approver lists, and
//! the same key to its revocation, which is about the ML-DSA half. Every
//! hybrid signature is low-S.
//!
//! # No randomness, no clock
//!
//! Every builder takes its nonce and its timestamps. This crate has no RNG and
//! no clock, deliberately: a library that silently supplies either becomes the
//! weakest link in somebody else's entropy or the reason a test cannot run
//! twice. The caller passes both, and the caller is the one who knows whether
//! it has a real CSPRNG.
//!
//! # Where this runs
//!
//! Wherever the key actually lives: a CLI, a daemon, an agent process. A
//! browser has no ML-DSA signer until the TypeScript SDK exists, so there is
//! no browser builder here.

use aethel_core::signing::Identity;

use crate::algorithm::Algorithm;
use crate::approval::Approval;
use crate::delegation::{Bounds, Delegation};
use crate::proof::{LoginProof, StepUpProof};
use crate::purposes::{
    AUTH_APPROVAL_V1, AUTH_DELEGATION_REVOCATION_V1, AUTH_LOGIN_V1, AUTH_REVOCATION_V1,
    AUTH_STEP_UP_V1, AUTH_SUCCESSION_V1,
};
use crate::statements::{DelegationRevocation, Revocation, RevokedBy, Succession};

/// The P-256 key of a hybrid holder.
#[cfg(feature = "hybrid")]
type Es256 = p256::SecretKey;
/// Without `hybrid` there is no such key: the type has no values, so a holder
/// can only be pure.
#[cfg(not(feature = "hybrid"))]
enum Es256 {}

/// An identity, and the one relying party it acts at.
pub struct Holder<'a> {
    identity: &'a Identity,
    es256: Option<&'a Es256>,
    public_key: Vec<u8>,
    audience: Vec<u8>,
}

/// Sign `message` under `purpose` with `identity`, hybrid when `es256` is
/// given. Every signature in this module goes through here.
///
/// Note the argument order: purpose first, then message. Both are `&[u8]`, so
/// transposing them compiles and signs over the wrong thing. Centralised so
/// every builder gets it right once.
fn sign_with(
    identity: &Identity,
    es256: Option<&Es256>,
    purpose: &[u8],
    message: &[u8],
) -> Vec<u8> {
    match es256 {
        #[cfg(feature = "hybrid")]
        Some(k) => identity
            .sign_composite_with_purpose(k, purpose, message)
            .expect("registry purposes are within MAX_CONTEXT_LEN"),
        #[cfg(not(feature = "hybrid"))]
        Some(never) => match *never {},
        None => identity
            .sign_with_purpose(purpose, message)
            .expect("registry purposes are within MAX_CONTEXT_LEN"),
    }
}

impl<'a> Holder<'a> {
    /// Bind `identity` to `audience` and sign pure `ML-DSA-65`. The public key
    /// is the 1,952-byte ML-DSA-65 key. A verifier with `require_hybrid` set
    /// refuses these statements.
    ///
    /// Use a **different identity per audience**. Nothing here enforces it, and
    /// everything here is shaped to make it the easy choice.
    pub fn new(identity: &'a Identity, audience: impl Into<Vec<u8>>) -> Self {
        Holder {
            identity,
            es256: None,
            public_key: identity.public_key(),
            audience: audience.into(),
        }
    }

    /// Bind `identity` and its P-256 key `es256` to `audience`. Statements are
    /// signed `ML-DSA-65-ES256`, the hybrid algorithm, and
    /// [`Holder::public_key`] is the 2,017-byte hybrid key. Use a different
    /// P-256 key per audience too. Needs the `hybrid` feature.
    #[cfg(feature = "hybrid")]
    pub fn new_hybrid(
        identity: &'a Identity,
        es256: &'a p256::SecretKey,
        audience: impl Into<Vec<u8>>,
    ) -> Self {
        Holder {
            identity,
            es256: Some(es256),
            public_key: identity.composite_public_key(es256).as_bytes().to_vec(),
            audience: audience.into(),
        }
    }

    /// The public key a relying party will know this holder by: the ML-DSA-65
    /// key (1,952 bytes), or the 2,017-byte hybrid key for a hybrid holder.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    /// The algorithm this holder signs with.
    pub fn algorithm(&self) -> Algorithm {
        if self.es256.is_some() {
            Algorithm::MlDsa65Es256
        } else {
            Algorithm::MlDsa65
        }
    }

    fn sign(&self, purpose: &[u8], message: &[u8]) -> Vec<u8> {
        sign_with(self.identity, self.es256, purpose, message)
    }

    /// A login proof, for an agent that re-proves on every request and keeps
    /// no session.
    ///
    /// The proof's `session_commitment` is always `None` here. The field is
    /// part of the wire format so a session flow can be added later without
    /// changing what an agent signs; this release has no session flow.
    pub fn login(&self, nonce: [u8; 32], issued_at: u64, valid_for_secs: u64) -> LoginProof {
        self.build_login(nonce, issued_at, valid_for_secs, None)
    }

    /// A login proof that is good for one request only.
    ///
    /// `request_digest` is a digest of the request, in the form the relying
    /// party defines (the README recommends one). The relying party computes
    /// the same digest from the request it receives and checks the proof with
    /// [`verify_login_for_request`](crate::verify_login_for_request), so a
    /// proof seen on the way cannot be attached to a different request.
    pub fn login_for_request(
        &self,
        nonce: [u8; 32],
        issued_at: u64,
        valid_for_secs: u64,
        request_digest: [u8; 32],
    ) -> LoginProof {
        self.build_login(nonce, issued_at, valid_for_secs, Some(request_digest))
    }

    /// One builder for both kinds of login proof, so each is signed once,
    /// over its final fields.
    fn build_login(
        &self,
        nonce: [u8; 32],
        issued_at: u64,
        valid_for_secs: u64,
        request_digest: Option<[u8; 32]>,
    ) -> LoginProof {
        let mut proof = LoginProof {
            alg: self.algorithm(),
            public_key: self.public_key(),
            audience: self.audience.clone(),
            nonce,
            issued_at,
            expires_at: issued_at.saturating_add(valid_for_secs),
            session_commitment: None,
            request_digest,
            signature: Vec::new(),
        };
        proof.signature = self.sign(AUTH_LOGIN_V1, &proof.signing_input());
        proof
    }

    /// Re-prove control for one specific action.
    ///
    /// `action_digest` is the relying party's own digest of what is about to
    /// happen. The holder should be shown what it means before signing;
    /// consenting to an opaque 32 bytes is consenting to nothing.
    pub fn step_up(
        &self,
        nonce: [u8; 32],
        issued_at: u64,
        valid_for_secs: u64,
        action_digest: [u8; 32],
    ) -> StepUpProof {
        let mut proof = StepUpProof {
            alg: self.algorithm(),
            public_key: self.public_key(),
            audience: self.audience.clone(),
            nonce,
            issued_at,
            expires_at: issued_at.saturating_add(valid_for_secs),
            action_digest,
            signature: Vec::new(),
        };
        proof.signature = self.sign(AUTH_STEP_UP_V1, &proof.signing_input());
        proof
    }

    /// As a delegation's principal (or one of its named approvers), approve
    /// one request its delegate made. Any holder can sign; whether the
    /// approval counts is [`crate::check_approval`]'s decision.
    ///
    /// Signs an [`Approval`] under `AUTH_APPROVAL_V1` naming this delegation,
    /// the relying party's `request_digest`, the `action` and the exact
    /// `amount`, which is what [`crate::check_approval`] compares against. Show
    /// the holder those values (and the audience) before signing: they are in
    /// the clear so that a holder can.
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &self,
        delegation: &Delegation,
        request_digest: &[u8; 32],
        action: &[u8],
        amount: u128,
        nonce: [u8; 32],
        issued_at: u64,
        valid_for_secs: u64,
    ) -> Approval {
        let mut approval = Approval {
            alg: self.algorithm(),
            approver_key: self.public_key(),
            audience: self.audience.clone(),
            delegation_id: delegation.id(),
            request_digest: *request_digest,
            action: action.to_vec(),
            amount,
            nonce,
            issued_at,
            expires_at: issued_at.saturating_add(valid_for_secs),
            signature: Vec::new(),
        };
        approval.signature = self.sign(AUTH_APPROVAL_V1, &approval.signing_input());
        approval
    }

    /// Grant `delegate_key` bounded authority to act at this audience.
    ///
    /// The delegate needs its own per-relying-party identity too. If an agent
    /// reuses one key across services, the delegations held at each of them
    /// share it, and anyone seeing two can join the agent across services.
    pub fn delegate_to(
        &self,
        delegate_key: Vec<u8>,
        bounds: Bounds,
        not_before: u64,
        expires_at: u64,
    ) -> Delegation {
        let mut delegation = Delegation {
            alg: self.algorithm(),
            principal_key: self.public_key(),
            delegate_key,
            audience: self.audience.clone(),
            bounds,
            not_before,
            expires_at,
            signature: Vec::new(),
        };
        delegation.signature = self.sign(delegation.purpose(), &delegation.signing_input());
        delegation
    }

    /// As [`Holder::delegate_to`], also naming `approvers`: keys that may sign
    /// an [`Approval`] under this delegation besides this principal.
    ///
    /// An empty `approvers` gives exactly what `delegate_to` gives. The
    /// limits (at most 8, each 1,952 or 2,017 bytes, no duplicates, none equal
    /// to the principal or delegate) are not enforced here:
    /// [`crate::verify_delegation`] refuses a delegation that breaks them with
    /// [`crate::AuthError::Malformed`].
    pub fn delegate_to_with_approvers(
        &self,
        delegate_key: Vec<u8>,
        bounds: Bounds,
        approvers: Vec<Vec<u8>>,
        not_before: u64,
        expires_at: u64,
    ) -> Delegation {
        self.delegate_to(
            delegate_key,
            Bounds {
                approvers,
                ..bounds
            },
            not_before,
            expires_at,
        )
    }

    /// End one delegation this identity granted, leaving its others standing.
    ///
    /// Signs a [`DelegationRevocation`] naming `delegation` by id, under
    /// `AUTH_DELEGATION_REVOCATION_V1`. The relying party checks it with
    /// [`crate::verify_delegation_revocation`] and then adds
    /// [`Delegation::id`] to the `revoked_delegations` it passes to
    /// [`crate::authorise`] and [`crate::check_approval`].
    ///
    /// # Panics
    ///
    /// Panics if this holder's key is not the delegation's `principal_key`, by
    /// exact bytes (the pure form of a hybrid principal is not it): only the
    /// principal can revoke a delegation, and a statement signed by anyone
    /// else would be refused by every verifier. Failing here
    /// puts the mistake at the call that made it. (The other builders cannot
    /// be misused this way, so none of them has a `Result` to follow; this
    /// one panics rather than invent one.)
    pub fn revoke_delegation(
        &self,
        delegation: &Delegation,
        issued_at: u64,
    ) -> DelegationRevocation {
        assert!(
            self.public_key() == delegation.principal_key,
            "only the delegation's principal can revoke it"
        );
        let mut revocation = DelegationRevocation {
            alg: self.algorithm(),
            principal_key: self.public_key(),
            audience: self.audience.clone(),
            delegation_id: delegation.id(),
            issued_at,
            signature: Vec::new(),
        };
        revocation.signature =
            self.sign(AUTH_DELEGATION_REVOCATION_V1, &revocation.signing_input());
        revocation
    }

    /// End this identity's own authority at this relying party.
    ///
    /// A holder can always do this. It needs nobody's permission, which is the
    /// point.
    pub fn revoke_self(&self, issued_at: u64) -> Revocation {
        let mut revocation = Revocation {
            alg: self.algorithm(),
            subject_key: self.public_key(),
            signer_key: self.public_key(),
            by: RevokedBy::Holder,
            audience: self.audience.clone(),
            issued_at,
            signature: Vec::new(),
        };
        revocation.signature = self.sign(AUTH_REVOCATION_V1, &revocation.signing_input());
        revocation
    }

    /// Name the key that continues this identity's authority here.
    ///
    /// Only the outgoing key can do this, which is why no operator can rotate
    /// a lost key, and why losing one without HTSS shares costs the
    /// relationship.
    pub fn name_successor(&self, to_key: Vec<u8>, issued_at: u64) -> Succession {
        let mut succession = Succession {
            alg: self.algorithm(),
            from_key: self.public_key(),
            to_key,
            audience: self.audience.clone(),
            issued_at,
            signature: Vec::new(),
        };
        succession.signature = self.sign(AUTH_SUCCESSION_V1, &succession.signing_input());
        succession
    }
}

/// Revoke another identity's authority, as a recognised authority.
///
/// Separate from [`Holder`] on purpose. Revoking someone else is not something
/// a holder does, and putting it on the same type would put it one dot away
/// from `revoke_self` for anyone exploring the API.
///
/// This only ever **removes** authority, which is why an operator may hold it.
/// There is deliberately no counterpart that grants any.
///
/// Signs `ML-DSA-65-ES256` with the authority's P-256 key `es256`, so the
/// authority key a relying party recognises is the 2,017-byte hybrid key. See
/// [`revoke_as_authority`] for the pure form.
#[cfg(feature = "hybrid")]
pub fn revoke_as_authority_hybrid(
    authority: &Identity,
    es256: &p256::SecretKey,
    subject_key: Vec<u8>,
    audience: impl Into<Vec<u8>>,
    issued_at: u64,
) -> Revocation {
    build_authority_revocation(
        authority,
        Some(es256),
        subject_key,
        audience.into(),
        issued_at,
    )
}

/// As [`revoke_as_authority_hybrid`], signed pure `ML-DSA-65`. The authority key is
/// the 1,952-byte key, and a verifier with `require_hybrid` refuses it.
pub fn revoke_as_authority(
    authority: &Identity,
    subject_key: Vec<u8>,
    audience: impl Into<Vec<u8>>,
    issued_at: u64,
) -> Revocation {
    build_authority_revocation(authority, None, subject_key, audience.into(), issued_at)
}

fn build_authority_revocation(
    authority: &Identity,
    es256: Option<&Es256>,
    subject_key: Vec<u8>,
    audience: Vec<u8>,
    issued_at: u64,
) -> Revocation {
    let (alg, signer_key) = match es256 {
        #[cfg(feature = "hybrid")]
        Some(k) => (
            Algorithm::MlDsa65Es256,
            authority.composite_public_key(k).as_bytes().to_vec(),
        ),
        #[cfg(not(feature = "hybrid"))]
        Some(never) => match *never {},
        None => (Algorithm::MlDsa65, authority.public_key()),
    };
    let mut revocation = Revocation {
        alg,
        subject_key,
        signer_key,
        by: RevokedBy::Authority,
        audience,
        issued_at,
        signature: Vec::new(),
    };
    revocation.signature = sign_with(
        authority,
        es256,
        AUTH_REVOCATION_V1,
        &revocation.signing_input(),
    );
    revocation
}
