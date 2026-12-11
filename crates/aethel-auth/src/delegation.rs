//! Delegation: a principal grants a delegate bounded authority to act.
//!
//! This is the generalisation of `aethel-vault`'s `SpendPolicy` beyond money.
//! The vault's shapes map across directly, which is deliberate rather than
//! coincidental, so an agent can hold a standing spend policy *inside* a
//! delegation and the two compose instead of colliding:
//!
//! | Vault | Here |
//! |---|---|
//! | `allow_rails` | [`Bounds::actions`] |
//! | `max_per_call` | [`Bounds::max_per_invocation`] |
//! | `daily_cap` | [`Bounds::max_total`] with [`Bounds::window_secs`] |
//! | `hitl_above` | [`Bounds::approval_required_above`] |
//!
//! # Statement here, enforcement there
//!
//! The same split as revocation. This crate checks that a delegation is
//! genuine, live, for this relying party, and that a proposed action falls
//! inside its *declared* scope. It cannot check a cumulative bound, because
//! "how much has been spent today" is state only the relying party holds.
//!
//! [`authorise`] therefore returns what the caller still has to enforce,
//! rather than silently returning `Ok` and letting a cap go unchecked.
//!
//! # Every party needs a per-relying-party identity
//!
//! A delegation names **both** a principal and a delegate. If an agent used
//! one identity everywhere, the delegations held at each relying party would
//! share that delegate key, and anyone seeing two of them could join the agent
//! across services. That is the correlating identifier the whole design
//! forbids, arriving through a side door.
//!
//! So D4 is a rule about every party to a statement, not only about people.
//! The `audience` field is what enforces it here: a delegation is valid at one
//! relying party and nowhere else, so there is deliberately no way to express
//! "this one delegation, everywhere". That object would be a cross-verifier
//! correlator by construction.
//!
//! # Ending a delegation
//!
//! A delegation ends at `expires_at`, when the relying party stops honouring
//! one of its two keys, or when its principal revokes it by id.
//!
//! A principal ends **one** delegation with a
//! [`DelegationRevocation`](crate::DelegationRevocation) (`Holder::revoke_delegation`,
//! behind the `holder` feature), which leaves its other delegations standing.
//! It ends **all** its delegates' authority at a relying party by revoking its
//! own key there (`Holder::revoke_self`).
//!
//! The revoked keys and the revoked delegation ids are the relying party's
//! state, so [`authorise`] takes both as inputs ([`RevokedKeys`] and
//! [`RevokedDelegations`]) and refuses a delegation whose `principal_key` or
//! `delegate_key` is in the first, or whose [`Delegation::id`] is in the
//! second. A caller cannot reach "authorised" without saying what it knows
//! about revocation. [`Delegation::id`] is also the stable key to track a
//! delegation by, for the running total.
//!
//! # Whose delegation it is
//!
//! A delegation is signed by its own `principal_key`, so the signature proves
//! only that *some* key granted it. Anyone can make a key and delegate to an
//! agent. Which principals count at this relying party (the accounts it has
//! enrolled) is the relying party's state too, so [`authorise`] takes the set
//! it recognises and refuses any other, the way [`crate::verify_revocation`]
//! takes the authority keys it recognises.
//!
//! # No sub-delegation
//!
//! A delegate cannot re-delegate. Not an oversight: each hop multiplies the
//! correlation surface and makes revocation a graph problem rather than a
//! lookup. If a chain is ever wanted, it should be designed on purpose.

use aethel_core::signing::verify_with_purpose;

use crate::error::AuthError;
use crate::proof::{push_len_prefixed, shake256_32, RequestBoundIdentity};
use crate::purposes::{AUTH_DELEGATION_V1, AUTH_DELEGATION_V2};
use subtle::ConstantTimeEq;

/// Monotonic revision counter tracking changes to a relying party's trust state
/// (enrolled principals, key revocations, delegation revocations, or key-domain
/// exclusions). Cached [`VerifiedDelegation`] handles record the revision (and
/// canonical principal-set digest) they were verified under and fail closed with
/// [`AuthError::TrustChanged`] the instant the relying party's trust state moves.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TrustRevision(pub u64);

impl TrustRevision {
    /// Initial revision (`0`).
    pub const INITIAL: Self = Self(0);

    /// Return the next monotonic revision (`self.0 + 1`).
    pub fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("trust revision overflow"))
    }
}

fn canonical_principal_set_digest(principals: &[Vec<u8>]) -> [u8; 32] {
    let mut sorted: Vec<&[u8]> = principals.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    sorted.dedup();
    let mut buf = Vec::with_capacity(32 + sorted.len() * 64);
    push_len_prefixed(&mut buf, b"aethel-auth/principal-set/v1");
    buf.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for p in sorted {
        push_len_prefixed(&mut buf, p);
    }
    shake256_32(&buf)
}

/// Relying-party trust directory maintaining enrolled principals, revocations,
/// excluded validator/settlement key domains, and an automatic monotonic
/// [`TrustRevision`] that invalidates cached [`VerifiedDelegation`] decisions
/// on any trust mutation.
#[derive(Debug, Clone, Default)]
pub struct TrustDirectory {
    revision: TrustRevision,
    principals: Vec<Vec<u8>>,
    revoked_keys: std::collections::BTreeSet<Vec<u8>>,
    revoked_delegations: std::collections::BTreeSet<[u8; 32]>,
    forbidden_validator_or_settlement_keys: std::collections::BTreeSet<Vec<u8>>,
}

impl TrustDirectory {
    /// Empty trust directory at [`TrustRevision::INITIAL`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Current monotonic trust revision.
    pub fn revision(&self) -> TrustRevision {
        self.revision
    }

    /// Recognised principal keys.
    pub fn principals(&self) -> &[Vec<u8>] {
        &self.principals
    }

    /// Revoked public keys.
    pub fn revoked_keys(&self) -> &std::collections::BTreeSet<Vec<u8>> {
        &self.revoked_keys
    }

    /// Revoked delegation IDs.
    pub fn revoked_delegations(&self) -> &std::collections::BTreeSet<[u8; 32]> {
        &self.revoked_delegations
    }

    /// Register a validator consensus or wallet settlement public key that MUST
    /// NEVER appear as an agent delegation principal, delegate, or approver.
    /// Bumps [`Self::revision`].
    pub fn forbid_external_domain_key(&mut self, public_key: Vec<u8>) -> Result<TrustRevision, AuthError> {
        if self.principals.contains(&public_key) {
            return Err(AuthError::KeyRoleConflict);
        }
        if self.forbidden_validator_or_settlement_keys.insert(public_key) {
            self.revision = self.revision.next();
        }
        Ok(self.revision)
    }

    /// Enrol a principal public key. Refuses keys registered in validator or
    /// settlement domains with [`AuthError::KeyRoleConflict`]. Bumps [`Self::revision`].
    pub fn enroll_principal(&mut self, principal_key: Vec<u8>) -> Result<TrustRevision, AuthError> {
        if self.forbidden_validator_or_settlement_keys.contains(&principal_key) {
            return Err(AuthError::KeyRoleConflict);
        }
        if !self.principals.contains(&principal_key) {
            self.principals.push(principal_key);
            self.revision = self.revision.next();
        }
        Ok(self.revision)
    }

    /// Remove an enrolled principal public key, bumping [`Self::revision`] so
    /// all cached [`VerifiedDelegation`] handles issued under the old trust view
    /// fail closed immediately.
    pub fn remove_principal(&mut self, principal_key: &[u8]) -> TrustRevision {
        let before = self.principals.len();
        self.principals.retain(|k| k.as_slice() != principal_key);
        if self.principals.len() != before {
            self.revision = self.revision.next();
        }
        self.revision
    }

    /// Record a verified key revocation, bumping [`Self::revision`].
    pub fn revoke_key(&mut self, public_key: Vec<u8>) -> TrustRevision {
        if self.revoked_keys.insert(public_key) {
            self.revision = self.revision.next();
        }
        self.revision
    }

    /// Record a verified delegation revocation, bumping [`Self::revision`].
    pub fn revoke_delegation(&mut self, delegation_id: [u8; 32]) -> TrustRevision {
        if self.revoked_delegations.insert(delegation_id) {
            self.revision = self.revision.next();
        }
        self.revision
    }

    fn ensure_no_domain_conflict(&self, delegation: &Delegation) -> Result<(), AuthError> {
        if self.forbidden_validator_or_settlement_keys.contains(&delegation.principal_key)
            || self.forbidden_validator_or_settlement_keys.contains(&delegation.delegate_key)
            || delegation
                .bounds
                .approvers
                .iter()
                .any(|a| self.forbidden_validator_or_settlement_keys.contains(a))
        {
            return Err(AuthError::KeyRoleConflict);
        }
        Ok(())
    }

    /// Verify a [`Delegation`] against this directory's current trust state and
    /// bind the resulting [`VerifiedDelegation`] to [`Self::revision`].
    pub fn verify_delegation(
        &self,
        delegation: &Delegation,
        expected_audience: &[u8],
        now: u64,
    ) -> Result<VerifiedDelegation, AuthError> {
        self.ensure_no_domain_conflict(delegation)?;
        VerifiedDelegation::verify_at_revision(
            delegation,
            expected_audience,
            &self.principals,
            &self.revoked_keys,
            &self.revoked_delegations,
            self.revision,
            now,
        )
    }

    /// Authorise a cached [`VerifiedDelegation`] against this directory,
    /// immediately rejecting stale handles with [`AuthError::TrustChanged`] if
    /// [`Self::revision`] or the principal set changed since `verify_delegation`.
    pub fn authorise_cached(
        &self,
        cached: &VerifiedDelegation,
        expected_audience: &[u8],
        delegate_key: &[u8],
        action: &[u8],
        amount: Option<u128>,
        now: u64,
    ) -> Result<RemainingObligations, AuthError> {
        if self.forbidden_validator_or_settlement_keys.contains(cached.principal_key())
            || self.forbidden_validator_or_settlement_keys.contains(cached.delegate_key())
            || cached
                .bounds
                .approvers
                .iter()
                .any(|a| self.forbidden_validator_or_settlement_keys.contains(a))
        {
            return Err(AuthError::KeyRoleConflict);
        }
        cached.authorise_at_revision(
            expected_audience,
            &self.principals,
            &self.revoked_keys,
            &self.revoked_delegations,
            self.revision,
            delegate_key,
            action,
            amount,
            now,
        )
    }

    /// Authorise a **privileged** delegated request, requiring both an
    /// unforgeable [`RequestBoundIdentity`] matching `expected_request_digest`
    /// and a live [`VerifiedDelegation`] matching [`Self::revision`].
    #[allow(clippy::too_many_arguments)]
    pub fn authorise_privileged_cached(
        &self,
        cached: &VerifiedDelegation,
        caller: &RequestBoundIdentity,
        expected_audience: &[u8],
        expected_request_digest: &[u8; 32],
        action: &[u8],
        amount: Option<u128>,
        now: u64,
    ) -> Result<RemainingObligations, AuthError> {
        if bool::from(expected_request_digest.ct_eq(&[0u8; 32])) {
            return Err(AuthError::RequestBindingRequired);
        }
        if !bool::from(caller.request_digest().ct_eq(expected_request_digest)) {
            return Err(AuthError::RequestMismatch);
        }
        if caller.audience() != expected_audience {
            return Err(AuthError::AudienceMismatch);
        }
        self.authorise_cached(
            cached,
            expected_audience,
            caller.public_key(),
            action,
            amount,
            now,
        )
    }
}

/// The most approvers a delegation may name.
pub const MAX_APPROVERS: usize = 8;

/// The keys this relying party has seen a verified revocation for.
///
/// [`authorise`] asks it about both keys of a delegation. Implemented for a
/// slice or `Vec` of keys, for `std`'s `HashSet` and `BTreeSet` of keys, and
/// for any `Fn(&[u8]) -> bool`, so a relying party can answer from its own
/// store.
///
/// Keys are compared as decoded bytes. Never answer this by comparing keys as
/// text: a store keyed on one text spelling of a key misses the same key
/// spelled another way, which is how a revoked key came back on 2026-10-14.
///
/// A relying party that has never received a revocation passes an empty
/// slice, `&[] as &[Vec<u8>]`. That is a statement about its state, made at
/// the call, rather than a default nobody chose.
pub trait RevokedKeys {
    /// Whether `public_key` has been revoked at this relying party.
    fn is_revoked(&self, public_key: &[u8]) -> bool;
}

impl RevokedKeys for [Vec<u8>] {
    fn is_revoked(&self, public_key: &[u8]) -> bool {
        self.iter().any(|k| k == public_key)
    }
}

impl RevokedKeys for Vec<Vec<u8>> {
    fn is_revoked(&self, public_key: &[u8]) -> bool {
        self.as_slice().is_revoked(public_key)
    }
}

impl<F: Fn(&[u8]) -> bool> RevokedKeys for F {
    fn is_revoked(&self, public_key: &[u8]) -> bool {
        self(public_key)
    }
}

impl<S: core::hash::BuildHasher> RevokedKeys for std::collections::HashSet<Vec<u8>, S> {
    fn is_revoked(&self, public_key: &[u8]) -> bool {
        self.contains(public_key)
    }
}

impl RevokedKeys for std::collections::BTreeSet<Vec<u8>> {
    fn is_revoked(&self, public_key: &[u8]) -> bool {
        self.contains(public_key)
    }
}

/// The delegations this relying party has seen a verified
/// [`DelegationRevocation`](crate::DelegationRevocation) for.
///
/// [`authorise`] and [`crate::check_approval`] ask it about
/// [`Delegation::id`] and refuse a delegation in it with
/// [`AuthError::Revoked`]. Implemented for a slice or `Vec` of ids, for
/// `std`'s `HashSet` and `BTreeSet` of ids, and for any
/// `Fn(&[u8; 32]) -> bool`, mirroring [`RevokedKeys`].
///
/// A relying party that has accepted no delegation revocation passes an empty
/// slice, `&[] as &[[u8; 32]]`: a statement about its state, made at the call.
pub trait RevokedDelegations {
    /// Whether the delegation with this [`Delegation::id`] has been revoked
    /// at this relying party.
    fn is_revoked_delegation(&self, id: &[u8; 32]) -> bool;
}

impl RevokedDelegations for [[u8; 32]] {
    fn is_revoked_delegation(&self, id: &[u8; 32]) -> bool {
        self.iter().any(|k| k == id)
    }
}

impl RevokedDelegations for Vec<[u8; 32]> {
    fn is_revoked_delegation(&self, id: &[u8; 32]) -> bool {
        self.as_slice().is_revoked_delegation(id)
    }
}

impl<F: Fn(&[u8; 32]) -> bool> RevokedDelegations for F {
    fn is_revoked_delegation(&self, id: &[u8; 32]) -> bool {
        self(id)
    }
}

impl<S: core::hash::BuildHasher> RevokedDelegations for std::collections::HashSet<[u8; 32], S> {
    fn is_revoked_delegation(&self, id: &[u8; 32]) -> bool {
        self.contains(id)
    }
}

impl RevokedDelegations for std::collections::BTreeSet<[u8; 32]> {
    fn is_revoked_delegation(&self, id: &[u8; 32]) -> bool {
        self.contains(id)
    }
}

/// What a delegate is permitted to do.
///
/// `actions`, `max_per_invocation`, `max_total` and `window_secs` are
/// *ceilings*: an empty or `None` one grants nothing rather than everything, so
/// a delegation that failed to say what it allowed authorises nothing, not all
/// of it. `approval_required_above` is the exception: it is a condition, not a
/// grant, and `None` means no request needs approval (see its doc).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bounds {
    /// Allow-list of action tags. Empty means no action is permitted.
    ///
    /// The crate does not interpret a tag; only the relying party knows what
    /// `b"transfer"` means. It only checks membership.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::vec_bytes"))]
    pub actions: Vec<Vec<u8>>,
    /// Ceiling on any single invocation. `None` means no single-invocation
    /// ceiling was set, which a caller passing an amount must treat as a
    /// refusal rather than as permission.
    pub max_per_invocation: Option<u128>,
    /// Ceiling on the sum over [`Bounds::window_secs`]. **Enforced by the
    /// relying party**, which is the only party holding the running total.
    pub max_total: Option<u128>,
    /// The window `max_total` applies over.
    pub window_secs: Option<u64>,
    /// Above this amount, a request needs the principal's [`crate::Approval`]
    /// before the relying party proceeds. The vault's `hitl_above`,
    /// generalised.
    ///
    /// **`None` means no request ever needs approval.** It is not a ceiling,
    /// so it does not follow the "`None` grants nothing" rule above; a
    /// principal who wants every request approved sets `Some(0)`.
    ///
    /// The threshold applies to each request on its own. Requests just under
    /// it need no approval however many there are, so a principal who cares
    /// about the sum sets `max_total` (and `window_secs`) as well.
    pub approval_required_above: Option<u128>,
    /// ML-DSA-65 keys that may sign an [`crate::Approval`] under this
    /// delegation **besides the principal**. Empty by default.
    ///
    /// An approver can approve and nothing else: it cannot sign a
    /// delegation, a [`crate::DelegationRevocation`] or any other statement
    /// for the principal, and nothing but [`crate::check_approval`] reads this
    /// list. A named approver that is in the relying party's revoked keys is
    /// refused with [`AuthError::Revoked`].
    ///
    /// **Content picks the version.** An empty list is a version 1
    /// delegation, byte for byte what 0.3 signs (same signed bytes, purpose
    /// and id). A non-empty list makes a version 2 delegation, which signs
    /// the version 1 bytes, then a `u32` BE count and each approver
    /// length-prefixed, under [`crate::purposes::AUTH_DELEGATION_V2`], with
    /// its own id label. So adding or removing an approver needs a new
    /// signature: the old one is refused with [`AuthError::BadSignature`].
    ///
    /// Limits, checked by [`verify_delegation`] before the signature, each
    /// refused with [`AuthError::Malformed`]: at most [`MAX_APPROVERS`], none
    /// empty, no duplicates, and none equal to the delegation's
    /// `principal_key` or `delegate_key`.
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            with = "crate::b64::vec_bytes"
        )
    )]
    pub approvers: Vec<Vec<u8>>,
}

/// A signed grant of bounded authority.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The granting identity's ML-DSA-65 public key, at this relying party.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub principal_key: Vec<u8>,
    /// The receiving identity's ML-DSA-65 public key, at this relying party.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub delegate_key: Vec<u8>,
    /// The relying party this delegation is valid at, and only there.
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub audience: Vec<u8>,
    /// What the delegate may do.
    pub bounds: Bounds,
    /// Unix seconds. Not valid before this.
    pub not_before: u64,
    /// Unix seconds. Not valid at or after this.
    pub expires_at: u64,
    /// ML-DSA-65 signature by the **principal**, under `AUTH_DELEGATION_V1`
    /// (version 1, no approvers) or `AUTH_DELEGATION_V2` (version 2).
    #[cfg_attr(feature = "serde", serde(with = "crate::b64::bytes"))]
    pub signature: Vec<u8>,
}

impl Delegation {
    /// The exact bytes the principal's signature covers.
    ///
    /// The delegate key *is* included, unlike the signer's own key in a login
    /// proof: it is not the key being verified against, so nothing else binds
    /// it, and an unbound delegate field would let anyone substitute
    /// themselves as the recipient.
    pub fn signing_input(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.audience.len());
        push_len_prefixed(&mut out, &self.delegate_key);
        push_len_prefixed(&mut out, &self.audience);
        out.extend_from_slice(&self.not_before.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());

        // Count-prefixed, then each entry length-prefixed, so an action list
        // cannot be re-split into a different list with the same bytes.
        out.extend_from_slice(&(self.bounds.actions.len() as u32).to_be_bytes());
        for action in &self.bounds.actions {
            push_len_prefixed(&mut out, action);
        }

        // `None` and `Some(0)` must not encode alike: one grants nothing, the
        // other sets a ceiling of zero, and a holder should be able to tell a
        // verifier which they meant.
        for field in [
            self.bounds.max_per_invocation,
            self.bounds.max_total,
            self.bounds.approval_required_above,
        ] {
            match field {
                Some(v) => {
                    out.push(1);
                    out.extend_from_slice(&v.to_be_bytes());
                }
                None => out.push(0),
            }
        }
        match self.bounds.window_secs {
            Some(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_be_bytes());
            }
            None => out.push(0),
        }

        // Version 2 only: the version 1 bytes above, untouched, then the
        // approvers. An empty list appends nothing, so a delegation without
        // approvers signs exactly what 0.3 signed.
        if self.is_v2() {
            out.extend_from_slice(&(self.bounds.approvers.len() as u32).to_be_bytes());
            for approver in &self.bounds.approvers {
                push_len_prefixed(&mut out, approver);
            }
        }

        out
    }

    /// Whether this is a version 2 delegation: it names approvers. Content
    /// alone decides, so there is no version field to disagree with it.
    pub(crate) fn is_v2(&self) -> bool {
        !self.bounds.approvers.is_empty()
    }

    /// The purpose this delegation is signed under: `AUTH_DELEGATION_V1`, or
    /// `AUTH_DELEGATION_V2` when it names approvers.
    pub(crate) fn purpose(&self) -> &'static [u8] {
        if self.is_v2() {
            AUTH_DELEGATION_V2
        } else {
            AUTH_DELEGATION_V1
        }
    }

    /// A stable 32-byte identifier for this delegation, for a relying party's
    /// own bookkeeping: the running total over `window_secs`, and refusing a
    /// delegation once either of its keys is revoked.
    ///
    /// `SHAKE-256` over a domain label, the principal key, the signed bytes and
    /// the signature, each length-prefixed. So it is one id per distinct
    /// signed statement. The label is `aethel-auth/delegation-id/v1`, or
    /// `.../v2` for a delegation with approvers.
    ///
    /// # What it is stable over, and what changes it
    ///
    /// The id depends on the principal key, every signed field (delegate key,
    /// audience, every bound, `not_before`, `expires_at`) and the signature
    /// bytes. It does not depend on the JSON spelling, and it does not change
    /// when the same delegation is read, stored or sent again.
    ///
    /// Signing is deterministic: `aethel-core` signs ML-DSA-65 without
    /// randomness, and so does `Holder::delegate_to`. So the
    /// same principal signing **identical terms twice gets the same signature
    /// and the same id**, and the two grants share one running total. That
    /// fails safe: it gives less budget, never more. A principal who wants a
    /// separate budget must change a signed term, for example `not_before`.
    ///
    /// A delegation signed elsewhere with a randomised ML-DSA signer has a
    /// different signature for the same terms, and so a different id. Do not
    /// rely on equal terms meaning an equal id unless you know how it was
    /// signed.
    ///
    /// Not a cross-relying-party identifier: a delegation is valid at one
    /// audience, and so is its id. Do not publish it anywhere that audience
    /// is not.
    pub fn id(&self) -> [u8; 32] {
        let mut input = Vec::with_capacity(5_600 + self.audience.len());
        push_len_prefixed(
            &mut input,
            if self.is_v2() {
                b"aethel-auth/delegation-id/v2"
            } else {
                b"aethel-auth/delegation-id/v1"
            },
        );
        push_len_prefixed(&mut input, &self.principal_key);
        push_len_prefixed(&mut input, &self.signing_input());
        push_len_prefixed(&mut input, &self.signature);
        shake256_32(&input)
    }
}

/// What the relying party must still enforce after [`authorise`] succeeds.
///
/// Two things only the relying party can do: keep the running total, and
/// obtain the principal's approval. Revocation and the principal are not
/// here, because [`authorise`] has already checked both against what the
/// caller passed it.
///
/// Returned rather than checked, because this crate holds no running totals
/// and cannot ask a human. Returning it makes the remaining obligation
/// explicit at the call site instead of leaving a cap silently unchecked, and
/// `#[must_use]` makes ignoring it a warning.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a delegation can leave a running total or an approval to the caller"]
pub struct RemainingObligations {
    /// Keep a running total for this delegate and refuse once it would exceed
    /// this over `window_secs`.
    pub cumulative_ceiling: Option<u128>,
    /// The window the ceiling applies over.
    pub window_secs: Option<u64>,
    /// This invocation is above the principal's approval threshold. Do not
    /// proceed until the **principal** has signed an [`crate::Approval`] of this
    /// request under this delegation, and [`crate::check_approval`] has
    /// accepted it.
    pub human_approval_required: bool,
}

impl RemainingObligations {
    /// Whether the caller can proceed with no further checks of its own:
    /// there is no running total to keep and no approval to obtain.
    ///
    /// The principal and revocation checks are not the caller's here; they
    /// were inputs to [`authorise`], which refused on either.
    pub fn is_clear(&self) -> bool {
        self.cumulative_ceiling.is_none() && !self.human_approval_required
    }
}

/// Check that a delegation is genuine, live, and for this relying party.
///
/// Verifies the principal's signature over the whole statement, including the
/// delegate key and every bound, so nothing in it can be altered after signing.
/// A delegation with approvers is checked under `AUTH_DELEGATION_V2`, one
/// without under `AUTH_DELEGATION_V1`, so neither can be relabelled as the
/// other. The approver limits ([`Bounds::approvers`]) are checked before the
/// signature and refused with [`AuthError::Malformed`].
///
/// **This is not enough to act on a delegation.** It checks the signature,
/// the window and the audience only. It does not check that the principal is
/// one you recognise, and it does not consult either revoked set, so a
/// delegation from a stranger, from a revoked key, or one you have revoked by
/// id passes it. Before acting, use [`authorise`] or
/// [`VerifiedDelegation::verify`], which run this check and those.
pub fn verify_delegation(
    delegation: &Delegation,
    expected_audience: &[u8],
    now: u64,
) -> Result<(), AuthError> {
    if delegation.principal_key.is_empty()
        || delegation.delegate_key.is_empty()
        || delegation.signature.is_empty()
        || delegation.audience.is_empty()
    {
        return Err(AuthError::Malformed);
    }

    check_approver_limits(delegation)?;

    if delegation.audience != expected_audience {
        return Err(AuthError::AudienceMismatch);
    }

    if now < delegation.not_before || now >= delegation.expires_at {
        return Err(AuthError::Expired);
    }

    let verified = verify_with_purpose(
        &delegation.principal_key,
        delegation.purpose(),
        &delegation.signing_input(),
        &delegation.signature,
    )
    .map_err(|_| AuthError::Malformed)?;

    if !verified {
        return Err(AuthError::BadSignature);
    }

    Ok(())
}

/// The limits on named approvers. Each violation is `Malformed`, and none
/// needs the signature, so they run first.
fn check_approver_limits(delegation: &Delegation) -> Result<(), AuthError> {
    let approvers = &delegation.bounds.approvers;
    if approvers.len() > MAX_APPROVERS {
        return Err(AuthError::Malformed);
    }
    for (i, a) in approvers.iter().enumerate() {
        if a.is_empty()
            || *a == delegation.principal_key
            || *a == delegation.delegate_key
            || approvers[..i].contains(a)
        {
            return Err(AuthError::Malformed);
        }
    }
    Ok(())
}

/// Decide whether a delegation authorises a specific attempt.
///
/// This is [`VerifiedDelegation::verify`] followed by
/// [`VerifiedDelegation::authorise`]. A relying party that sees the same
/// delegation on many requests should keep the [`VerifiedDelegation`] and
/// re-check it, rather than verify the signature each time.
///
/// - `principals` is the set of principal keys this relying party recognises:
///   the accounts it has enrolled, or the one account this request is for. A
///   delegation from any other key is refused with
///   [`AuthError::NotAuthorised`], however well it is signed. An empty set
///   recognises nobody.
/// - `revoked` is what this relying party knows about revocation. A
///   delegation whose principal or delegate key is in it is refused with
///   [`AuthError::Revoked`].
/// - `revoked_delegations` is the set of delegation ids this relying party has
///   accepted a [`DelegationRevocation`](crate::DelegationRevocation) for. A
///   delegation whose [`Delegation::id`] is in it is refused with
///   [`AuthError::Revoked`], before the signature is checked.
/// - `delegate_key` is the identity that actually presented a proof, which the
///   caller has already authenticated. Checking it against the delegation is
///   what stops a valid delegation being used by someone it was not issued to.
/// - `amount` is the quantity this attempt carries. `None` is accepted only
///   under a delegation that sets no amount bound at all (no
///   `max_per_invocation`, `max_total` or `approval_required_above`). Under a
///   delegation that sets one, `None` is refused, because "the caller did not
///   say" and "there is nothing to count" look the same here and only one of
///   them is safe. An action that carries no quantity under a bounded
///   delegation passes `Some(0)`, which says so.
#[allow(clippy::too_many_arguments)]
pub fn authorise<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
    delegation: &Delegation,
    expected_audience: &[u8],
    principals: &[Vec<u8>],
    revoked: &R,
    revoked_delegations: &D,
    delegate_key: &[u8],
    action: &[u8],
    amount: Option<u128>,
    now: u64,
) -> Result<RemainingObligations, AuthError> {
    VerifiedDelegation::verify(
        delegation,
        expected_audience,
        principals,
        revoked,
        revoked_delegations,
        now,
    )?
    .authorise(
        expected_audience,
        revoked,
        revoked_delegations,
        delegate_key,
        action,
        amount,
        now,
    )
}

/// A delegation that has been verified once, kept so each later request is
/// re-checked without verifying the signature again.
///
/// Build one with [`VerifiedDelegation::verify`], which does everything
/// [`authorise`] does except the per-attempt checks. Then, for each request,
/// call [`VerifiedDelegation::authorise`], or [`VerifiedDelegation::recheck`]
/// when only the standing conditions matter. Both re-check the audience, the
/// validity window and both revoked sets against what the caller passes *now*,
/// so a revocation or an expiry after the handle was built still refuses.
///
/// It stores no signature, so a re-check is structurally unable to verify one
/// again: the expensive part happened once, in `verify`.
///
/// # Threat model
///
/// The handle is a record that *this process* verified a delegation. It is not
/// a credential:
///
/// - It cannot be forged from bytes. It has no public fields, no public
///   constructor other than `verify`, and no `serde` or `Default`
///   implementation, so the only way to hold one is to have passed a
///   delegation through `verify` in this process.
/// - It cannot be carried to another audience. Every re-check takes the
///   expected audience and compares it with the one verified.
/// - It trusts only the process that built it. Do not persist it, send it
///   over a wire, or share it across a trust boundary: the receiver would be
///   trusting a claim, not a verification. Send the [`Delegation`] and let the
///   receiver verify it.
///
/// It does not remember the principal set it was verified against. A caller
/// that keeps a handle past a change to its enrolled principals must drop it.
///
/// ```compile_fail
/// use aethel_auth::VerifiedDelegation;
///
/// // A struct literal cannot forge a handle outside this crate.
/// let forged = VerifiedDelegation {
///     id: [0u8; 32],
///     principal_key: vec![1],
///     delegate_key: vec![2],
///     audience: vec![3],
///     bounds: Default::default(),
///     not_before: 0,
///     expires_at: u64::MAX,
/// };
/// ```
#[derive(Debug, Clone)]
pub struct VerifiedDelegation {
    id: [u8; 32],
    principal_key: Vec<u8>,
    delegate_key: Vec<u8>,
    audience: Vec<u8>,
    bounds: Bounds,
    not_before: u64,
    expires_at: u64,
    principal_set_digest: [u8; 32],
    verified_revision: Option<TrustRevision>,
}

impl VerifiedDelegation {
    /// Verify a delegation and keep the result.
    ///
    /// Checks, in this order, everything [`authorise`] checks before the
    /// per-attempt parts: `principals` recognises the principal, neither key
    /// nor the delegation id is revoked, then [`verify_delegation`] (fields,
    /// audience, window, signature). Errors are those of [`authorise`].
    ///
    /// `principals` is checked here and its canonical digest is recorded on the
    /// handle; prefer [`Self::verify_at_revision`] + [`Self::authorise_at_revision`]
    /// (or [`TrustDirectory`]) so trust changes invalidate cached handles
    /// automatically.
    pub fn verify<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        delegation: &Delegation,
        expected_audience: &[u8],
        principals: &[Vec<u8>],
        revoked: &R,
        revoked_delegations: &D,
        now: u64,
    ) -> Result<Self, AuthError> {
        Self::verify_inner(
            delegation,
            expected_audience,
            principals,
            revoked,
            revoked_delegations,
            None,
            now,
        )
    }

    /// Verify a delegation at a specific [`TrustRevision`], recording both the
    /// revision and the canonical `principals` digest on the returned handle.
    pub fn verify_at_revision<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        delegation: &Delegation,
        expected_audience: &[u8],
        principals: &[Vec<u8>],
        revoked: &R,
        revoked_delegations: &D,
        revision: TrustRevision,
        now: u64,
    ) -> Result<Self, AuthError> {
        Self::verify_inner(
            delegation,
            expected_audience,
            principals,
            revoked,
            revoked_delegations,
            Some(revision),
            now,
        )
    }

    fn verify_inner<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        delegation: &Delegation,
        expected_audience: &[u8],
        principals: &[Vec<u8>],
        revoked: &R,
        revoked_delegations: &D,
        verified_revision: Option<TrustRevision>,
        now: u64,
    ) -> Result<Self, AuthError> {
        // Set membership before the signature: both are cheap, and the public
        // error is the same for every refusal, so the order tells a prober
        // nothing.
        if !principals.contains(&delegation.principal_key) {
            return Err(AuthError::NotAuthorised);
        }
        let id = delegation.id();
        if revoked.is_revoked(&delegation.principal_key)
            || revoked.is_revoked(&delegation.delegate_key)
            || revoked_delegations.is_revoked_delegation(&id)
        {
            return Err(AuthError::Revoked);
        }

        verify_delegation(delegation, expected_audience, now)?;

        Ok(Self {
            id,
            principal_key: delegation.principal_key.clone(),
            delegate_key: delegation.delegate_key.clone(),
            audience: delegation.audience.clone(),
            bounds: delegation.bounds.clone(),
            not_before: delegation.not_before,
            expires_at: delegation.expires_at,
            principal_set_digest: canonical_principal_set_digest(principals),
            verified_revision,
        })
    }

    /// Re-check the conditions that can change after `verify`: the audience,
    /// the validity window, and both revoked sets. Never verifies a signature.
    ///
    /// Errors: [`AuthError::AudienceMismatch`] for another audience,
    /// [`AuthError::Expired`] outside the window (as [`verify_delegation`]
    /// reports it), [`AuthError::Revoked`] if the principal key, the delegate
    /// key or the delegation id is revoked.
    pub fn recheck<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        &self,
        expected_audience: &[u8],
        revoked: &R,
        revoked_delegations: &D,
        now: u64,
    ) -> Result<(), AuthError> {
        if self.audience != expected_audience {
            return Err(AuthError::AudienceMismatch);
        }
        if now < self.not_before || now >= self.expires_at {
            return Err(AuthError::Expired);
        }
        if revoked.is_revoked(&self.principal_key)
            || revoked.is_revoked(&self.delegate_key)
            || revoked_delegations.is_revoked_delegation(&self.id)
        {
            return Err(AuthError::Revoked);
        }
        Ok(())
    }

    /// Decide whether this delegation authorises a specific attempt: a
    /// [`recheck`](Self::recheck), then the per-attempt checks. The arguments
    /// `delegate_key`, `action` and `amount` mean what they do for the free
    /// [`authorise`].
    #[allow(clippy::too_many_arguments)]
    pub fn authorise<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        &self,
        expected_audience: &[u8],
        revoked: &R,
        revoked_delegations: &D,
        delegate_key: &[u8],
        action: &[u8],
        amount: Option<u128>,
        now: u64,
    ) -> Result<RemainingObligations, AuthError> {
        self.recheck(expected_audience, revoked, revoked_delegations, now)?;

        if self.delegate_key != delegate_key {
            return Err(AuthError::NotDelegated);
        }

        if !self.bounds.actions.iter().any(|a| a == action) {
            return Err(AuthError::NotDelegated);
        }

        let bounds = &self.bounds;
        let sets_an_amount_bound = bounds.max_per_invocation.is_some()
            || bounds.max_total.is_some()
            || bounds.approval_required_above.is_some();
        if amount.is_none() && sets_an_amount_bound {
            return Err(AuthError::NotDelegated);
        }

        if let Some(amount) = amount {
            // An amount against a delegation that set no per-invocation ceiling is
            // refused. The alternative reading, that an absent ceiling means
            // unlimited, turns a forgetful principal into an unbounded one.
            match bounds.max_per_invocation {
                Some(ceiling) if amount <= ceiling => {}
                _ => return Err(AuthError::NotDelegated),
            }
        }

        let human_approval_required = match (amount, bounds.approval_required_above) {
            (Some(amount), Some(threshold)) => amount > threshold,
            _ => false,
        };

        Ok(RemainingObligations {
            cumulative_ceiling: bounds.max_total,
            window_secs: bounds.window_secs,
            human_approval_required,
        })
    }

    /// Re-check standing conditions **and** invalidate the cached handle with
    /// [`AuthError::TrustChanged`] if `current_revision` differs from the
    /// revision recorded at [`Self::verify_at_revision`] or if `principals`
    /// changed since verification.
    pub fn recheck_at_revision<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        &self,
        expected_audience: &[u8],
        principals: &[Vec<u8>],
        revoked: &R,
        revoked_delegations: &D,
        current_revision: TrustRevision,
        now: u64,
    ) -> Result<(), AuthError> {
        self.recheck(expected_audience, revoked, revoked_delegations, now)?;
        if self.verified_revision != Some(current_revision) {
            return Err(AuthError::TrustChanged);
        }
        let current_digest = canonical_principal_set_digest(principals);
        if !bool::from(self.principal_set_digest.ct_eq(&current_digest))
            || !principals.contains(&self.principal_key)
        {
            return Err(AuthError::TrustChanged);
        }
        Ok(())
    }

    /// Authorise a delegated attempt while enforcing [`Self::recheck_at_revision`].
    #[allow(clippy::too_many_arguments)]
    pub fn authorise_at_revision<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
        &self,
        expected_audience: &[u8],
        principals: &[Vec<u8>],
        revoked: &R,
        revoked_delegations: &D,
        current_revision: TrustRevision,
        delegate_key: &[u8],
        action: &[u8],
        amount: Option<u128>,
        now: u64,
    ) -> Result<RemainingObligations, AuthError> {
        self.recheck_at_revision(
            expected_audience,
            principals,
            revoked,
            revoked_delegations,
            current_revision,
            now,
        )?;
        self.authorise(
            expected_audience,
            revoked,
            revoked_delegations,
            delegate_key,
            action,
            amount,
            now,
        )
    }

    /// The [`TrustRevision`] this handle was verified at, if created via
    /// [`Self::verify_at_revision`] or [`TrustDirectory::verify_delegation`].
    pub fn verified_revision(&self) -> Option<TrustRevision> {
        self.verified_revision
    }

    /// The [`Delegation::id`] of the verified delegation.
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The principal's public key.
    pub fn principal_key(&self) -> &[u8] {
        &self.principal_key
    }

    /// The delegate's public key.
    pub fn delegate_key(&self) -> &[u8] {
        &self.delegate_key
    }
}

/// Authorise a **privileged** delegated operation end-to-end, requiring an
/// unforgeable [`RequestBoundIdentity`] whose signed `request_digest` matches
/// the server-computed non-zero `expected_request_digest`.
#[allow(clippy::too_many_arguments)]
pub fn authorise_privileged<R: RevokedKeys + ?Sized, D: RevokedDelegations + ?Sized>(
    delegation: &Delegation,
    caller: &RequestBoundIdentity,
    expected_audience: &[u8],
    expected_request_digest: &[u8; 32],
    principals: &[Vec<u8>],
    revoked: &R,
    revoked_delegations: &D,
    action: &[u8],
    amount: Option<u128>,
    now: u64,
) -> Result<RemainingObligations, AuthError> {
    if bool::from(expected_request_digest.ct_eq(&[0u8; 32])) {
        return Err(AuthError::RequestBindingRequired);
    }
    if !bool::from(caller.request_digest().ct_eq(expected_request_digest)) {
        return Err(AuthError::RequestMismatch);
    }
    if caller.audience() != expected_audience {
        return Err(AuthError::AudienceMismatch);
    }
    authorise(
        delegation,
        expected_audience,
        principals,
        revoked,
        revoked_delegations,
        caller.public_key(),
        action,
        amount,
        now,
    )
}
