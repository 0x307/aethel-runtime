//! Hybrid (`ML-DSA-65-ES256`) and pure (`ML-DSA-65`) statements, end to end.
//!
//! A verifier that accepts the wrong thing is the failure that matters, so
//! every refusal here has a control that passes: the same statement, built the
//! same way, which the verifier accepts. A refusal that held with no passing
//! control beside it could be a broken harness.

use std::collections::{BTreeSet, HashSet};

use aethel_auth::delegation::RevokedKeys;
use aethel_auth::purposes::AUTH_DELEGATION_V1;
use aethel_auth::MlDsaHalf;
use aethel_auth::{
    authorise, check_approval, ml_dsa_half, retired_key, revoke_as_authority_hybrid, verify_delegation,
    verify_delegation_revocation, verify_login, verify_login_for_request, verify_revocation,
    verify_step_up, verify_succession, Algorithm, Approval, AuthError, Bounds, Delegation,
    DelegationRevocation, Holder, InMemoryNonceStore, LoginProof, Revocation, StepUpProof,
    Succession, VerifiedDelegation, VerifyParams, ES256_COMPOSITE_KEY_LEN, ML_DSA_65_KEY_LEN,
};
use aethel_core::signing::Identity;
use pqc_sig::jose::composite::signature_is_low_s;

const AUDIENCE: &[u8] = b"https://pay.example.com";
const NOW: u64 = 1_800_000_000;
const ML_DSA_SIG_LEN: usize = 3_309;
const NO_KEYS: &[Vec<u8>] = &[];
const NO_DELEGATIONS: &[[u8; 32]] = &[];
const REQUEST: [u8; 32] = [0x40; 32];

fn block_on<F: core::future::Future>(f: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut f = Box::pin(f);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future parked"),
    }
}

/// One party: an identity and its P-256 key. It can act hybrid or pure.
struct Party {
    id: Identity,
    es: p256::SecretKey,
}

fn party(seed: u8) -> Party {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8).wrapping_add(0x80);
    }
    Party {
        id: Identity::generate(&[seed; 32]).expect("32 bytes of entropy"),
        es: p256::SecretKey::from_slice(&d).expect("a scalar in range"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Pure,
    Hybrid,
}

const KINDS: [Kind; 2] = [Kind::Hybrid, Kind::Pure];

impl Party {
    fn holder(&self, kind: Kind) -> Holder<'_> {
        match kind {
            Kind::Hybrid => Holder::new_hybrid(&self.id, &self.es, AUDIENCE),
            Kind::Pure => Holder::new(&self.id, AUDIENCE),
        }
    }

    fn key(&self, kind: Kind) -> Vec<u8> {
        self.holder(kind).public_key()
    }
}

fn params(require_hybrid: bool) -> VerifyParams<'static> {
    VerifyParams {
        expected_audience: AUDIENCE,
        now: NOW,
        max_age_secs: 300,
        require_hybrid,
    }
}

fn bounds() -> Bounds {
    Bounds {
        actions: vec![b"pay".to_vec()],
        max_per_invocation: Some(1_000),
        max_total: Some(5_000),
        window_secs: Some(3_600),
        approval_required_above: Some(100),
        approvers: Vec::new(),
    }
}

fn delegation(principal: &Party, delegate: &Party, kind: Kind) -> Delegation {
    principal
        .holder(kind)
        .delegate_to(delegate.key(kind), bounds(), NOW - 10, NOW + 3_600)
}

fn authorise_ok(
    d: &Delegation,
    principals: &[Vec<u8>],
    delegate_key: &[u8],
    require_hybrid: bool,
) -> Result<(), AuthError> {
    authorise(
        d,
        AUDIENCE,
        principals,
        NO_KEYS,
        NO_DELEGATIONS,
        delegate_key,
        b"pay",
        Some(50),
        NOW,
        require_hybrid,
    )
    .map(|_| ())
}

fn login_check<R: RevokedKeys + ?Sized>(
    proof: &LoginProof,
    revoked: &R,
    require_hybrid: bool,
) -> Result<(), AuthError> {
    block_on(verify_login(
        proof,
        params(require_hybrid),
        revoked,
        &InMemoryNonceStore::new(),
    ))
    .map(|_| ())
}

fn approval_check(
    d: &Delegation,
    a: &Approval,
    principals: &[Vec<u8>],
    revoked: &[Vec<u8>],
    require_hybrid: bool,
) -> Result<(), AuthError> {
    block_on(check_approval(
        d,
        a,
        params(require_hybrid),
        principals,
        revoked,
        NO_DELEGATIONS,
        &REQUEST,
        b"pay",
        500,
        &InMemoryNonceStore::new(),
    ))
}

fn approve(approver: &Party, kind: Kind, d: &Delegation, nonce: u8) -> Approval {
    approver
        .holder(kind)
        .approve(d, &REQUEST, b"pay", 500, [nonce; 32], NOW - 1, 60)
}

// ---- the algorithm type -----------------------------------------------------------

#[test]
fn the_algorithm_bytes_and_names_are_exactly_two() {
    assert_eq!(Algorithm::from_byte(0x01), Some(Algorithm::MlDsa65));
    assert_eq!(Algorithm::from_byte(0x02), Some(Algorithm::MlDsa65Es256));
    for b in (0..=255u8).filter(|b| *b != 1 && *b != 2) {
        assert_eq!(Algorithm::from_byte(b), None, "{b:#x}");
    }
    assert_eq!(Algorithm::from_name("ML-DSA-65"), Some(Algorithm::MlDsa65));
    assert_eq!(
        Algorithm::from_name("ML-DSA-65-ES256"),
        Some(Algorithm::MlDsa65Es256)
    );
    for n in [
        "none",
        "HS256",
        "ES256",
        "ml-dsa-65",
        "ML-DSA-65-ES256 ",
        "",
    ] {
        assert_eq!(Algorithm::from_name(n), None, "{n:?}");
    }
    for a in [Algorithm::MlDsa65, Algorithm::MlDsa65Es256] {
        assert_eq!(Algorithm::from_byte(a.byte()), Some(a));
        assert_eq!(Algorithm::from_name(a.name()), Some(a));
    }
    assert_eq!(Algorithm::MlDsa65.key_len(), ML_DSA_65_KEY_LEN);
    assert_eq!(Algorithm::MlDsa65Es256.key_len(), ES256_COMPOSITE_KEY_LEN);
}

// ---- every statement type signs and verifies, binary and JSON ---------------------

/// Round-trip through JSON.
fn via_json<T: serde::Serialize + serde::de::DeserializeOwned>(v: &T) -> T {
    serde_json::from_value(serde_json::to_value(v).unwrap()).unwrap()
}

#[test]
fn every_statement_type_signs_and_verifies_under_both_algorithms() {
    for kind in KINDS {
        let (owner, agent, other) = (party(1), party(2), party(3));
        let h = owner.holder(kind);
        let principals = [h.public_key()];
        let pk = h.public_key();
        let want = match kind {
            Kind::Hybrid => Algorithm::MlDsa65Es256,
            Kind::Pure => Algorithm::MlDsa65,
        };

        // Login, both kinds, binary and JSON.
        let plain = h.login([1; 32], NOW - 5, 60);
        let bound = h.login_for_request([2; 32], NOW - 5, 60, REQUEST);
        for p in [&plain, &bound] {
            assert_eq!(p.alg, want, "{kind:?}");
        }
        for p in [
            plain.clone(),
            via_json(&plain),
            LoginProof::from_bytes(&plain.to_bytes()).unwrap(),
        ] {
            login_check(&p, NO_KEYS, false).unwrap_or_else(|e| panic!("{kind:?} login: {e:?}"));
        }
        for p in [
            bound.clone(),
            via_json(&bound),
            LoginProof::from_bytes(&bound.to_bytes()).unwrap(),
        ] {
            block_on(verify_login_for_request(
                &p,
                params(false),
                &REQUEST,
                NO_KEYS,
                &InMemoryNonceStore::new(),
            ))
            .unwrap_or_else(|e| panic!("{kind:?} bound login: {e:?}"));
        }

        // Step-up (JSON only: it has no binary form).
        let step = h.step_up([3; 32], NOW - 5, 60, [9; 32]);
        assert_eq!(step.alg, want);
        for s in [step.clone(), via_json(&step)] {
            block_on(verify_step_up(
                &s,
                params(false),
                &[9; 32],
                NO_KEYS,
                &InMemoryNonceStore::new(),
            ))
            .unwrap_or_else(|e| panic!("{kind:?} step-up: {e:?}"));
        }

        // Delegation, with and without approvers.
        let plain_d = delegation(&owner, &agent, kind);
        let with_approvers = h.delegate_to_with_approvers(
            agent.key(kind),
            bounds(),
            vec![other.key(kind)],
            NOW - 10,
            NOW + 3_600,
        );
        for d in [&plain_d, &with_approvers] {
            assert_eq!(d.alg, want);
            for c in [
                d.clone(),
                via_json(d),
                Delegation::from_bytes(&d.to_bytes()).unwrap(),
            ] {
                verify_delegation(&c, AUDIENCE, NOW, false)
                    .unwrap_or_else(|e| panic!("{kind:?} delegation: {e:?}"));
                authorise_ok(&c, &principals, &agent.key(kind), false)
                    .unwrap_or_else(|e| panic!("{kind:?} authorise: {e:?}"));
            }
        }

        // Approval, by the principal and by a named approver.
        let by_principal = approve(&owner, kind, &plain_d, 4);
        let by_named = approve(&other, kind, &with_approvers, 5);
        for (d, a) in [(&plain_d, &by_principal), (&with_approvers, &by_named)] {
            assert_eq!(a.alg, want);
            for c in [
                a.clone(),
                via_json(a),
                Approval::from_bytes(&a.to_bytes()).unwrap(),
            ] {
                approval_check(d, &c, &principals, NO_KEYS, false)
                    .unwrap_or_else(|e| panic!("{kind:?} approval: {e:?}"));
            }
        }

        // Key revocation: by the holder, and by an authority.
        let own = h.revoke_self(NOW - 5);
        let auth = party(9);
        let by_authority = match kind {
            Kind::Hybrid => revoke_as_authority_hybrid(&auth.id, &auth.es, agent.key(kind), AUDIENCE, NOW),
            Kind::Pure => aethel_auth::revoke_as_authority(
                &auth.id,
                agent.key(kind),
                AUDIENCE,
                NOW,
            ),
        };
        for r in [own.clone(), via_json(&own)] {
            verify_revocation(&r, AUDIENCE, NO_KEYS, false).unwrap();
        }
        for r in [by_authority.clone(), via_json(&by_authority)] {
            verify_revocation(&r, AUDIENCE, &[auth.key(kind)], false).unwrap();
        }

        // Succession.
        let succ = h.name_successor(other.key(kind), NOW - 5);
        for s in [succ.clone(), via_json(&succ)] {
            verify_succession(&s, AUDIENCE, false).unwrap();
            assert_eq!(retired_key(&s, AUDIENCE, false).unwrap(), pk);
        }

        // Delegation revocation.
        let rev = h.revoke_delegation(&plain_d, NOW - 5);
        assert_eq!(rev.alg, want);
        for r in [
            rev.clone(),
            via_json(&rev),
            DelegationRevocation::from_bytes(&rev.to_bytes()).unwrap(),
        ] {
            verify_delegation_revocation(&r, &plain_d, AUDIENCE, false).unwrap();
        }
    }
}

// ---- the algorithm is signed -------------------------------------------------------

#[test]
fn the_alg_byte_is_the_first_byte_of_every_signing_input() {
    for kind in KINDS {
        let (a, b) = (party(1), party(2));
        let h = a.holder(kind);
        let want = if kind == Kind::Hybrid { 0x02 } else { 0x01 };
        let d = delegation(&a, &b, kind);
        let inputs: Vec<(&str, Vec<u8>)> = vec![
            ("login", h.login([1; 32], NOW, 60).signing_input()),
            (
                "step-up",
                h.step_up([1; 32], NOW, 60, [2; 32]).signing_input(),
            ),
            ("delegation", d.signing_input()),
            ("approval", approve(&a, kind, &d, 1).signing_input()),
            ("revocation", h.revoke_self(NOW).signing_input()),
            (
                "succession",
                h.name_successor(b.key(kind), NOW).signing_input(),
            ),
            (
                "delegation revocation",
                h.revoke_delegation(&d, NOW).signing_input(),
            ),
        ];
        for (name, input) in inputs {
            assert_eq!(input[0], want, "{name} {kind:?}");
        }
    }
}

/// Changing the algorithm on a signed statement changes what was signed, so it
/// cannot be re-labelled: the signature fails even when every length is made
/// consistent with the new label.
#[test]
fn relabelling_the_algorithm_breaks_the_signature() {
    let (owner, agent) = (party(1), party(2));
    let hybrid = delegation(&owner, &agent, Kind::Hybrid);
    let pure = delegation(&owner, &agent, Kind::Pure);
    // Controls: both verify as made.
    verify_delegation(&hybrid, AUDIENCE, NOW, false).unwrap();
    verify_delegation(&pure, AUDIENCE, NOW, false).unwrap();

    // Hybrid relabelled pure, key and signature cut to the pure sizes.
    let mut as_pure = hybrid.clone();
    as_pure.alg = Algorithm::MlDsa65;
    // Only the label changed: the key is the wrong length for it.
    assert_eq!(
        verify_delegation(&as_pure, AUDIENCE, NOW, false),
        Err(AuthError::Malformed)
    );
    as_pure.principal_key.truncate(ML_DSA_65_KEY_LEN);
    as_pure.signature.truncate(ML_DSA_SIG_LEN);
    assert_eq!(
        verify_delegation(&as_pure, AUDIENCE, NOW, false),
        Err(AuthError::BadSignature)
    );

    // Pure relabelled hybrid, given the hybrid key.
    let mut as_hybrid = pure.clone();
    as_hybrid.alg = Algorithm::MlDsa65Es256;
    assert_eq!(
        verify_delegation(&as_hybrid, AUDIENCE, NOW, false),
        Err(AuthError::Malformed)
    );
    as_hybrid.principal_key = owner.key(Kind::Hybrid);
    assert_eq!(
        verify_delegation(&as_hybrid, AUDIENCE, NOW, false),
        Err(AuthError::BadSignature)
    );
}

// ---- binary and JSON algorithm refusals -------------------------------------------

fn decode_delegation(b: &[u8]) -> Result<Delegation, AuthError> {
    Delegation::from_bytes(b)
}

#[test]
fn an_unknown_binary_alg_byte_is_refused_and_a_known_one_passes() {
    let (owner, agent) = (party(1), party(2));
    for kind in KINDS {
        let d = delegation(&owner, &agent, kind);
        let good = d.to_bytes();
        // Control: as built, it decodes and verifies.
        let back = decode_delegation(&good).unwrap();
        verify_delegation(&back, AUDIENCE, NOW, false).unwrap();

        for bad in [0x00u8, 0x03, 0xFF] {
            // Header alone.
            let mut b = good.clone();
            b[2] = bad;
            assert_eq!(
                decode_delegation(&b),
                Err(AuthError::AlgorithmNotAccepted),
                "{kind:?} header {bad:#x}"
            );
            // Header and the signed copy both changed.
            let at = 3 + 4 + d.principal_key.len() + 4;
            let mut b = good.clone();
            b[2] = bad;
            b[at] = bad;
            assert_eq!(
                decode_delegation(&b),
                Err(AuthError::AlgorithmNotAccepted),
                "{kind:?} both {bad:#x}"
            );
            // The signed copy alone: the header and the signed block disagree.
            let mut b = good.clone();
            b[at] = bad;
            assert_eq!(
                decode_delegation(&b),
                Err(AuthError::Malformed),
                "{kind:?} signed {bad:#x}"
            );
        }
    }
}

#[test]
fn flipping_the_alg_byte_between_1_and_2_is_refused() {
    let (owner, agent) = (party(1), party(2));
    for kind in KINDS {
        let d = delegation(&owner, &agent, kind);
        let good = d.to_bytes();
        let at = 3 + 4 + d.principal_key.len() + 4;
        let flipped = if kind == Kind::Hybrid { 0x01 } else { 0x02 };
        // Header only, signed copy only, and both: each is refused, because
        // the copies disagree or the signer key is the wrong length for the
        // new label.
        for (header, signed) in [(true, false), (false, true), (true, true)] {
            let mut b = good.clone();
            if header {
                b[2] = flipped;
            }
            if signed {
                b[at] = flipped;
            }
            assert_eq!(
                decode_delegation(&b),
                Err(AuthError::Malformed),
                "{kind:?} header={header} signed={signed}"
            );
        }
        // Control: the same statement re-signed with the other algorithm
        // passes, and so does the original.
        let other = delegation(
            &owner,
            &agent,
            if kind == Kind::Hybrid {
                Kind::Pure
            } else {
                Kind::Hybrid
            },
        );
        for d in [&d, &other] {
            let back = decode_delegation(&d.to_bytes()).unwrap();
            verify_delegation(&back, AUDIENCE, NOW, false).unwrap();
        }
    }
}

/// JSON `alg` of anything but the two names, or none at all, does not decode.
fn json_alg_refusals<
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + core::fmt::Debug,
>(
    name: &str,
    v: &T,
) {
    let json = serde_json::to_value(v).unwrap();
    // Control: as serialised, it decodes to the same value.
    assert_eq!(
        serde_json::from_value::<T>(json.clone()).unwrap(),
        *v,
        "{name}"
    );
    for bad in ["none", "HS256", "ES256", "ml-dsa-65", "ML-DSA-44", ""] {
        let mut j = json.clone();
        j["alg"] = serde_json::Value::String(bad.into());
        assert!(
            serde_json::from_value::<T>(j).is_err(),
            "{name}: alg {bad:?} decoded"
        );
    }
    let mut j = json.clone();
    j.as_object_mut().unwrap().remove("alg");
    assert!(
        serde_json::from_value::<T>(j).is_err(),
        "{name}: no alg decoded"
    );
    let mut j = json;
    j["alg"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<T>(j).is_err(),
        "{name}: null alg decoded"
    );
}

#[test]
fn json_alg_of_none_hs256_es256_or_missing_is_refused_for_every_type() {
    let (owner, agent) = (party(1), party(2));
    for kind in KINDS {
        let h = owner.holder(kind);
        let d = delegation(&owner, &agent, kind);
        json_alg_refusals("login", &h.login([1; 32], NOW, 60));
        json_alg_refusals("step-up", &h.step_up([1; 32], NOW, 60, [2; 32]));
        json_alg_refusals("delegation", &d);
        json_alg_refusals("approval", &approve(&owner, kind, &d, 1));
        json_alg_refusals("revocation", &h.revoke_self(NOW));
        json_alg_refusals("succession", &h.name_successor(agent.key(kind), NOW));
        json_alg_refusals("delegation revocation", &h.revoke_delegation(&d, NOW));
    }
}

// ---- a classical-only statement ---------------------------------------------------

/// A statement whose signer key is a 65-byte P-256 point and whose signature
/// is a valid ECDSA signature over the signing input is refused, under either
/// algorithm label.
#[test]
fn a_classical_only_statement_is_refused() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let (owner, agent) = (party(1), party(2));
    let sk = SigningKey::from(&party(7).es);
    let point = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    assert_eq!(point.len(), 65);

    let template = delegation(&owner, &agent, Kind::Pure);
    for alg in [Algorithm::MlDsa65, Algorithm::MlDsa65Es256] {
        let mut d = template.clone();
        d.alg = alg;
        d.principal_key = point.clone();
        let sig: Signature = sk.sign(&d.signing_input());
        d.signature = sig.to_der().as_bytes().to_vec();
        assert_eq!(
            verify_delegation(&d, AUDIENCE, NOW, false),
            Err(AuthError::Malformed),
            "{alg:?}"
        );
        // Also with the policy on and off, whatever the policy.
        assert!(verify_delegation(&d, AUDIENCE, NOW, true).is_err());
    }

    // The same for a login proof.
    let mut login = owner.holder(Kind::Pure).login([1; 32], NOW - 5, 60);
    login.public_key = point.clone();
    let sig: Signature = sk.sign(&login.signing_input());
    login.signature = sig.to_der().as_bytes().to_vec();
    assert_eq!(
        login_check(&login, NO_KEYS, false),
        Err(AuthError::Malformed)
    );

    // Controls: the same delegation re-signed hybrid passes, and so does one
    // signed pure.
    for kind in KINDS {
        let d = delegation(&owner, &agent, kind);
        verify_delegation(&d, AUDIENCE, NOW, false).unwrap();
    }
}

/// A key inside a statement that is not 1,952 or 2,017 bytes is refused, at
/// verification and not only on the wire; exactly those two lengths pass.
#[test]
fn keys_inside_a_statement_are_exactly_1952_or_2017_bytes() {
    let (owner, agent, other) = (party(1), party(2), party(3));
    let h = owner.holder(Kind::Hybrid);
    let at_len = |n: usize| vec![9u8; n];

    for n in [0usize, 32, 65, 1_951, 1_953, 2_016, 2_018] {
        let d = h.delegate_to(at_len(n), bounds(), NOW - 10, NOW + 60);
        assert_eq!(
            verify_delegation(&d, AUDIENCE, NOW, false),
            Err(AuthError::Malformed),
            "delegate {n}"
        );
        let d = h.delegate_to_with_approvers(
            agent.key(Kind::Hybrid),
            bounds(),
            vec![at_len(n)],
            NOW - 10,
            NOW + 60,
        );
        assert_eq!(
            verify_delegation(&d, AUDIENCE, NOW, false),
            Err(AuthError::Malformed),
            "approver {n}"
        );
        let s = h.name_successor(at_len(n), NOW);
        assert_eq!(
            verify_succession(&s, AUDIENCE, false),
            Err(AuthError::Malformed),
            "successor {n}"
        );
        let mut r = h.revoke_self(NOW);
        r.subject_key = at_len(n);
        r.signer_key = h.public_key();
        assert_eq!(
            verify_revocation(&r, AUDIENCE, NO_KEYS, false),
            Err(AuthError::Malformed),
            "subject {n}"
        );
    }
    // Controls: a pure key and a hybrid key are both fine in each place.
    for kind in KINDS {
        let d = h.delegate_to_with_approvers(
            agent.key(kind),
            bounds(),
            vec![other.key(kind)],
            NOW - 10,
            NOW + 60,
        );
        verify_delegation(&d, AUDIENCE, NOW, false).unwrap();
        verify_succession(&h.name_successor(other.key(kind), NOW), AUDIENCE, false).unwrap();
        let mut r = h.revoke_self(NOW);
        // Holder revocation: the subject is the signer, so only a self
        // revocation by this key passes; an authority revocation names others.
        r.subject_key = h.public_key();
        verify_revocation(&r, AUDIENCE, NO_KEYS, false).unwrap();
        let auth = party(9);
        let by = revoke_as_authority_hybrid(&auth.id, &auth.es, other.key(kind), AUDIENCE, NOW);
        verify_revocation(&by, AUDIENCE, &[auth.key(Kind::Hybrid)], false).unwrap();
    }
}

// ---- stripping either half --------------------------------------------------------

#[test]
fn stripping_or_replacing_either_half_of_a_hybrid_signature_fails() {
    let (owner, agent) = (party(1), party(2));
    let h = owner.holder(Kind::Hybrid);
    let d = delegation(&owner, &agent, Kind::Hybrid);
    // A second statement by the same key, for valid halves over other bytes.
    let mut other = d.clone();
    other.not_before -= 1;
    other.signature = h
        .delegate_to(
            agent.key(Kind::Hybrid),
            bounds(),
            other.not_before,
            other.expires_at,
        )
        .signature;
    verify_delegation(&other, AUDIENCE, NOW, false).unwrap(); // control: valid for its own bytes

    verify_delegation(&d, AUDIENCE, NOW, false).unwrap(); // control
    assert!(d.signature.len() > ML_DSA_SIG_LEN);
    let (ml, ec) = d.signature.split_at(ML_DSA_SIG_LEN);
    let (other_ml, other_ec) = other.signature.split_at(ML_DSA_SIG_LEN);

    // A valid pure ML-DSA signature over exactly these bytes and this purpose.
    let pure_over_same = owner
        .id
        .sign_with_purpose(AUTH_DELEGATION_V1, &d.signing_input())
        .unwrap();
    assert_eq!(pure_over_same.len(), ML_DSA_SIG_LEN);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("ML-DSA half only", ml.to_vec()),
        ("ECDSA half only", ec.to_vec()),
        (
            "ML-DSA half removed, zeros in place",
            [&[0u8; ML_DSA_SIG_LEN][..], ec].concat(),
        ),
        ("ECDSA half removed", [ml, &[][..]].concat()),
        (
            "ML-DSA half from another statement",
            [other_ml, ec].concat(),
        ),
        ("ECDSA half from another statement", [ml, other_ec].concat()),
        (
            "ML-DSA half a pure signature over the same bytes",
            [&pure_over_same[..], ec].concat(),
        ),
        (
            "truncated by one byte",
            d.signature[..d.signature.len() - 1].to_vec(),
        ),
        (
            "empty ECDSA half and short ML-DSA",
            ml[..ML_DSA_SIG_LEN - 1].to_vec(),
        ),
    ];
    for (name, sig) in cases {
        let mut c = d.clone();
        c.signature = sig;
        assert_eq!(
            verify_delegation(&c, AUDIENCE, NOW, false),
            Err(AuthError::BadSignature),
            "{name}"
        );
    }
    // The same on a login proof, which goes through the other verify path.
    let login = h.login([1; 32], NOW - 5, 60);
    login_check(&login, NO_KEYS, false).unwrap(); // control
    for sig in [
        login.signature[..ML_DSA_SIG_LEN].to_vec(),
        login.signature[ML_DSA_SIG_LEN..].to_vec(),
    ] {
        let mut c = login.clone();
        c.signature = sig;
        assert_eq!(
            login_check(&c, NO_KEYS, false),
            Err(AuthError::BadSignature)
        );
    }
}

// ---- require_hybrid, on every entry point ----------------------------------------

/// Run every verifying entry point on statements of `kind`, with the policy
/// as given. Each entry is (name, result).
fn every_entry_point(kind: Kind, require: bool) -> Vec<(&'static str, Result<(), AuthError>)> {
    let (owner, agent, other) = (party(1), party(2), party(3));
    let h = owner.holder(kind);
    let principals = [h.public_key()];
    let d = delegation(&owner, &agent, kind);
    let approval = approve(&owner, kind, &d, 4);
    let auth = party(9);
    let by_authority = match kind {
        Kind::Hybrid => revoke_as_authority_hybrid(&auth.id, &auth.es, agent.key(kind), AUDIENCE, NOW),
        Kind::Pure => {
            aethel_auth::revoke_as_authority(&auth.id, agent.key(kind), AUDIENCE, NOW)
        }
    };
    let succession = h.name_successor(other.key(kind), NOW - 5);
    let delegation_revocation = h.revoke_delegation(&d, NOW - 5);
    let step = h.step_up([3; 32], NOW - 5, 60, [9; 32]);
    let bound = h.login_for_request([2; 32], NOW - 5, 60, REQUEST);

    vec![
        (
            "verify_login",
            login_check(&h.login([1; 32], NOW - 5, 60), NO_KEYS, require),
        ),
        (
            "verify_login_for_request",
            block_on(verify_login_for_request(
                &bound,
                params(require),
                &REQUEST,
                NO_KEYS,
                &InMemoryNonceStore::new(),
            ))
            .map(|_| ()),
        ),
        (
            "verify_step_up",
            block_on(verify_step_up(
                &step,
                params(require),
                &[9; 32],
                NO_KEYS,
                &InMemoryNonceStore::new(),
            ))
            .map(|_| ()),
        ),
        (
            "verify_delegation",
            verify_delegation(&d, AUDIENCE, NOW, require),
        ),
        (
            "authorise",
            authorise_ok(&d, &principals, &agent.key(kind), require),
        ),
        (
            "VerifiedDelegation::verify",
            VerifiedDelegation::verify(
                &d,
                AUDIENCE,
                &principals,
                NO_KEYS,
                NO_DELEGATIONS,
                NOW,
                require,
            )
            .map(|_| ()),
        ),
        (
            "check_approval",
            approval_check(&d, &approval, &principals, NO_KEYS, require),
        ),
        (
            "verify_revocation (holder)",
            verify_revocation(&h.revoke_self(NOW - 5), AUDIENCE, NO_KEYS, require),
        ),
        (
            "verify_revocation (authority)",
            verify_revocation(&by_authority, AUDIENCE, &[auth.key(kind)], require),
        ),
        (
            "verify_succession",
            verify_succession(&succession, AUDIENCE, require),
        ),
        (
            "retired_key",
            retired_key(&succession, AUDIENCE, require).map(|_| ()),
        ),
        (
            "verify_delegation_revocation",
            verify_delegation_revocation(&delegation_revocation, &d, AUDIENCE, require),
        ),
    ]
}

#[test]
fn require_hybrid_refuses_a_pure_statement_at_every_entry_point() {
    let on = every_entry_point(Kind::Pure, true);
    assert_eq!(on.len(), 12, "every entry point is covered");
    for (name, r) in &on {
        assert_eq!(
            *r,
            Err(AuthError::AlgorithmNotAccepted),
            "{name} accepted a pure statement"
        );
    }
}

#[test]
fn control_without_require_hybrid_the_same_pure_statements_pass() {
    for (name, r) in every_entry_point(Kind::Pure, false) {
        assert_eq!(r, Ok(()), "{name}");
    }
}

#[test]
fn control_with_require_hybrid_hybrid_statements_pass() {
    for require in [true, false] {
        for (name, r) in every_entry_point(Kind::Hybrid, require) {
            assert_eq!(r, Ok(()), "{name} require={require}");
        }
    }
}

/// `check_approval` applies the policy to the delegation and to the approval:
/// a hybrid delegation with a pure approval is refused when it is on.
#[test]
fn require_hybrid_covers_the_approval_as_well_as_the_delegation() {
    let (owner, agent) = (party(1), party(2));
    // A principal set naming both forms, so only the policy decides.
    let principals = [owner.key(Kind::Hybrid), owner.key(Kind::Pure)];
    let d = delegation(&owner, &agent, Kind::Hybrid);
    // The approver is a named approver in its pure form.
    let with_approver = owner.holder(Kind::Hybrid).delegate_to_with_approvers(
        agent.key(Kind::Hybrid),
        bounds(),
        vec![owner.key(Kind::Pure)],
        NOW - 10,
        NOW + 3_600,
    );
    let pure_approval = approve(&owner, Kind::Pure, &with_approver, 6);
    let hybrid_approval = approve(&owner, Kind::Hybrid, &d, 7);
    assert_eq!(
        approval_check(&with_approver, &pure_approval, &principals, NO_KEYS, true),
        Err(AuthError::AlgorithmNotAccepted)
    );
    // Controls: off, it passes; and a hybrid approval passes when on.
    approval_check(&with_approver, &pure_approval, &principals, NO_KEYS, false).unwrap();
    approval_check(&d, &hybrid_approval, &principals, NO_KEYS, true).unwrap();
}

/// A policy refusal is its own variant: not a malformed statement and not a
/// bad signature, and it says the same thing outward as any other refusal.
#[test]
fn the_policy_refusal_is_distinct_and_uniform_outward() {
    let err = every_entry_point(Kind::Pure, true).remove(0).1.unwrap_err();
    assert_eq!(err, AuthError::AlgorithmNotAccepted);
    assert_ne!(err, AuthError::Malformed);
    assert_ne!(err, AuthError::BadSignature);
    assert_eq!(
        err.public_message(),
        AuthError::BadSignature.public_message()
    );
    assert!(err.is_rejection());
}

// ---- the delegation id does not cover the signature (F1) -------------------------

const N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

fn int32(input: &[u8]) -> ([u8; 32], &[u8]) {
    assert_eq!(input[0], 0x02);
    let len = input[1] as usize;
    let v = &input[2..2 + len];
    let v = if v[0] == 0 { &v[1..] } else { v };
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    (out, &input[2 + len..])
}

fn der_int(out: &mut Vec<u8>, raw: &[u8; 32]) {
    let mut i = 0;
    while i + 1 < 32 && raw[i] == 0 {
        i += 1;
    }
    let t = &raw[i..];
    out.push(0x02);
    if t[0] >= 0x80 {
        out.push(t.len() as u8 + 1);
        out.push(0);
    } else {
        out.push(t.len() as u8);
    }
    out.extend_from_slice(t);
}

/// The same signature with the ECDSA `s` replaced by `n - s`.
fn flip_s(sig: &[u8]) -> Vec<u8> {
    let der = &sig[ML_DSA_SIG_LEN..];
    let (r, rest) = int32(&der[2..]);
    let (mut s, _) = int32(rest);
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = N[i] as i16 - s[i] as i16 - borrow;
        if d < 0 {
            s[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            s[i] = d as u8;
            borrow = 0;
        }
    }
    let mut body = Vec::new();
    der_int(&mut body, &r);
    der_int(&mut body, &s);
    let mut out = sig[..ML_DSA_SIG_LEN].to_vec();
    out.push(0x30);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

#[test]
fn flipping_the_ecdsa_s_keeps_the_id_and_is_refused() {
    let (owner, agent) = (party(1), party(2));
    let d = delegation(&owner, &agent, Kind::Hybrid);
    let principals = [owner.key(Kind::Hybrid)];

    let mut flipped = d.clone();
    flipped.signature = flip_s(&d.signature);
    // The flip is real: a different, high-S, signature.
    assert_ne!(flipped.signature, d.signature);
    assert!(signature_is_low_s(&d.signature).unwrap());
    assert!(!signature_is_low_s(&flipped.signature).unwrap());

    // Same id: the id does not cover the signature.
    assert_eq!(flipped.id(), d.id());
    // Refused by authorise, and by verify_delegation.
    assert_eq!(
        authorise_ok(&flipped, &principals, &agent.key(Kind::Hybrid), false),
        Err(AuthError::BadSignature)
    );
    assert_eq!(
        verify_delegation(&flipped, AUDIENCE, NOW, false),
        Err(AuthError::BadSignature)
    );
    // Control: the original passes.
    authorise_ok(&d, &principals, &agent.key(Kind::Hybrid), false).unwrap();

    // And a revocation by id covers the altered copy too.
    let revoked_ids = [d.id()];
    assert_eq!(
        authorise(
            &flipped,
            AUDIENCE,
            &principals,
            NO_KEYS,
            &revoked_ids[..],
            &agent.key(Kind::Hybrid),
            b"pay",
            Some(50),
            NOW,
            false
        )
        .map(|_| ()),
        Err(AuthError::Revoked)
    );
}

#[test]
fn equal_terms_from_one_principal_give_one_id_however_signed() {
    let (owner, agent) = (party(1), party(2));
    for kind in KINDS {
        let a = delegation(&owner, &agent, kind);
        let b = delegation(&owner, &agent, kind);
        assert_eq!(a.id(), b.id());
        let mut c = a.clone();
        c.signature = vec![1, 2, 3];
        assert_eq!(a.id(), c.id());
        // Control: a changed term, a changed algorithm and a changed principal
        // each change it.
        let mut changed = a.clone();
        changed.not_before += 1;
        assert_ne!(a.id(), changed.id());
        let mut relabelled = a.clone();
        relabelled.alg = if kind == Kind::Hybrid {
            Algorithm::MlDsa65
        } else {
            Algorithm::MlDsa65Es256
        };
        assert_ne!(a.id(), relabelled.id());
        assert_ne!(a.id(), delegation(&party(5), &agent, kind).id());
    }
    // The same terms in the two forms are two delegations (two principals).
    assert_ne!(
        delegation(&owner, &agent, Kind::Hybrid).id(),
        delegation(&owner, &agent, Kind::Pure).id()
    );
}

// ---- low-S --------------------------------------------------------------------------

#[test]
fn every_hybrid_signature_the_holder_makes_is_low_s() {
    let (owner, agent) = (party(1), party(2));
    let h = owner.holder(Kind::Hybrid);
    let mut seen = 0;
    for i in 0..48u8 {
        let login = h.login([i; 32], NOW + u64::from(i), 60);
        assert!(signature_is_low_s(&login.signature).unwrap(), "login {i}");
        let d = h.delegate_to(
            agent.key(Kind::Hybrid),
            bounds(),
            NOW + u64::from(i),
            NOW + 1_000,
        );
        assert!(signature_is_low_s(&d.signature).unwrap(), "delegation {i}");
        let a = approve(&owner, Kind::Hybrid, &d, i);
        assert!(signature_is_low_s(&a.signature).unwrap(), "approval {i}");
        let s = h.step_up([i; 32], NOW, 60, [i; 32]);
        assert!(signature_is_low_s(&s.signature).unwrap(), "step-up {i}");
        seen += 4;
    }
    assert_eq!(seen, 192);
}

// ---- revocation matches the ML-DSA half -------------------------------------------

/// Every shape of revoked set this crate implements, built from `keys`.
fn revoked_sets(keys: &[Vec<u8>]) -> Vec<(&'static str, Box<dyn RevokedKeys>)> {
    let owned: Vec<Vec<u8>> = keys.to_vec();
    let half_keys: Vec<Vec<u8>> = keys.iter().map(|k| ml_dsa_half(k).to_vec()).collect();
    let whole_keys = owned.clone();
    vec![
        ("Vec", Box::new(owned.clone())),
        (
            "HashSet",
            Box::new(owned.iter().cloned().collect::<HashSet<_>>()),
        ),
        (
            "BTreeSet",
            Box::new(owned.iter().cloned().collect::<BTreeSet<_>>()),
        ),
        // A store that holds halves only, and a closure that compares halves,
        // as the trait documents.
        ("Vec of halves", Box::new(half_keys.clone())),
        (
            "BTreeSet of halves",
            Box::new(half_keys.iter().cloned().collect::<BTreeSet<_>>()),
        ),
        (
            "closure",
            Box::new(move |h: MlDsaHalf<'_>| {
                half_keys.iter().any(|s| s.as_slice() == h.as_bytes())
            }),
        ),
        (
            "closure over whole keys",
            Box::new(move |h: MlDsaHalf<'_>| whole_keys.iter().any(|s| h.matches(s))),
        ),
    ]
}

#[test]
fn revoking_one_form_of_a_key_refuses_the_other_form() {
    let owner = party(1);
    let (hybrid_key, pure_key) = (owner.key(Kind::Hybrid), owner.key(Kind::Pure));
    let unrelated = party(8);
    let unrelated_keys = [unrelated.key(Kind::Hybrid), unrelated.key(Kind::Pure)];

    for revoked_form in KINDS {
        let revoked_key = owner.key(revoked_form);
        for (set_name, set) in revoked_sets(std::slice::from_ref(&revoked_key)) {
            // Both the pure and the hybrid statement from this identity.
            for signing in KINDS {
                let login = owner.holder(signing).login([1; 32], NOW - 5, 60);
                assert_eq!(
                    login_check(&login, &*set, false),
                    Err(AuthError::Revoked),
                    "{set_name}: revoked {revoked_form:?}, login signed {signing:?}"
                );
            }
        }
        // Control: an unrelated revoked key refuses neither.
        for (set_name, set) in revoked_sets(&unrelated_keys) {
            for signing in KINDS {
                let login = owner.holder(signing).login([1; 32], NOW - 5, 60);
                login_check(&login, &*set, false).unwrap_or_else(|e| {
                    panic!("{set_name}: unrelated key refused {signing:?}: {e:?}")
                });
            }
        }
    }
    assert_ne!(hybrid_key, pure_key);
    assert_eq!(ml_dsa_half(&hybrid_key), &pure_key[..]);
}

#[test]
fn revocation_by_half_applies_to_delegations_delegates_approvers_and_step_ups() {
    let (owner, agent, approver) = (party(1), party(2), party(3));
    let principals = [owner.key(Kind::Hybrid), owner.key(Kind::Pure)];
    for form in KINDS {
        for other_form in KINDS {
            // The principal revoked in `form`, the delegation signed in `other_form`.
            let d = delegation(&owner, &agent, other_form);
            for (n, set) in revoked_sets(&[owner.key(form)]) {
                let r = authorise(
                    &d,
                    AUDIENCE,
                    &principals,
                    &*set,
                    NO_DELEGATIONS,
                    &agent.key(other_form),
                    b"pay",
                    Some(50),
                    NOW,
                    false,
                );
                assert_eq!(r.map(|_| ()), Err(AuthError::Revoked), "principal {n}");
            }
            // The delegate revoked in `form`, presented in `other_form`.
            let d = delegation(&owner, &agent, other_form);
            for (n, set) in revoked_sets(&[agent.key(form)]) {
                let r = authorise(
                    &d,
                    AUDIENCE,
                    &principals,
                    &*set,
                    NO_DELEGATIONS,
                    &agent.key(other_form),
                    b"pay",
                    Some(50),
                    NOW,
                    false,
                );
                assert_eq!(r.map(|_| ()), Err(AuthError::Revoked), "delegate {n}");
            }
            // A named approver revoked in one form, approving in the other.
            let named = owner.holder(other_form).delegate_to_with_approvers(
                agent.key(other_form),
                bounds(),
                vec![approver.key(other_form)],
                NOW - 10,
                NOW + 3_600,
            );
            let approval = approve(&approver, other_form, &named, 8);
            let revoked = vec![approver.key(form)];
            assert_eq!(
                approval_check(&named, &approval, &principals, &revoked, false),
                Err(AuthError::Revoked),
                "approver {form:?}/{other_form:?}"
            );
            // Step-up.
            let step = owner
                .holder(other_form)
                .step_up([3; 32], NOW - 5, 60, [9; 32]);
            for (n, set) in revoked_sets(&[owner.key(form)]) {
                let r = block_on(verify_step_up(
                    &step,
                    params(false),
                    &[9; 32],
                    &*set,
                    &InMemoryNonceStore::new(),
                ));
                assert_eq!(r.map(|_| ()), Err(AuthError::Revoked), "step-up {n}");
            }
        }
    }
    // Controls: nothing revoked, or only an unrelated key, and all pass.
    let unrelated = vec![party(8).key(Kind::Hybrid)];
    for kind in KINDS {
        let d = delegation(&owner, &agent, kind);
        let _ = authorise(
            &d,
            AUDIENCE,
            &principals,
            &unrelated,
            NO_DELEGATIONS,
            &agent.key(kind),
            b"pay",
            Some(50),
            NOW,
            false,
        )
        .unwrap();
        let named = owner.holder(kind).delegate_to_with_approvers(
            agent.key(kind),
            bounds(),
            vec![approver.key(kind)],
            NOW - 10,
            NOW + 3_600,
        );
        let approval = approve(&approver, kind, &named, 9);
        approval_check(&named, &approval, &principals, &unrelated, false).unwrap();
    }
}

#[test]
fn a_retired_key_refuses_both_forms_of_its_identity() {
    let (owner, next) = (party(1), party(4));
    // A pure key names a successor and is retired; the hybrid form of the
    // same identity is then refused too.
    let s = owner
        .holder(Kind::Pure)
        .name_successor(next.key(Kind::Hybrid), NOW - 5);
    let retired = retired_key(&s, AUDIENCE, false).unwrap();
    assert_eq!(retired, owner.key(Kind::Pure));
    let revoked = vec![retired];
    for signing in KINDS {
        let login = owner.holder(signing).login([1; 32], NOW - 5, 60);
        assert_eq!(
            login_check(&login, &revoked, false),
            Err(AuthError::Revoked),
            "{signing:?}"
        );
    }
    // Control: the successor is not refused.
    login_check(
        &next.holder(Kind::Hybrid).login([2; 32], NOW - 5, 60),
        &revoked,
        false,
    )
    .unwrap();
}

// ---- key identity: no downgrade by key form --------------------------------------

#[test]
fn a_principal_set_holding_the_hybrid_key_refuses_the_pure_form() {
    let (owner, agent) = (party(1), party(2));
    let hybrid_set = [owner.key(Kind::Hybrid)];
    let pure_set = [owner.key(Kind::Pure)];

    let hybrid_d = delegation(&owner, &agent, Kind::Hybrid);
    let pure_d = delegation(&owner, &agent, Kind::Pure);
    // Control: each passes against its own form.
    authorise_ok(&hybrid_d, &hybrid_set, &agent.key(Kind::Hybrid), false).unwrap();
    authorise_ok(&pure_d, &pure_set, &agent.key(Kind::Pure), false).unwrap();
    // The other form is a different principal, in both directions.
    assert_eq!(
        authorise_ok(&pure_d, &hybrid_set, &agent.key(Kind::Pure), false),
        Err(AuthError::NotAuthorised)
    );
    assert_eq!(
        authorise_ok(&hybrid_d, &pure_set, &agent.key(Kind::Hybrid), false),
        Err(AuthError::NotAuthorised)
    );
    // And the delegate: a delegation to the hybrid delegate key is not usable
    // by the pure form of that delegate.
    assert_eq!(
        authorise_ok(&hybrid_d, &hybrid_set, &agent.key(Kind::Pure), false),
        Err(AuthError::NotDelegated)
    );
}

#[test]
fn an_approver_list_holding_the_hybrid_key_refuses_the_pure_form() {
    let (owner, agent, approver) = (party(1), party(2), party(3));
    let principals = [owner.key(Kind::Hybrid)];
    let d = owner.holder(Kind::Hybrid).delegate_to_with_approvers(
        agent.key(Kind::Hybrid),
        bounds(),
        vec![approver.key(Kind::Hybrid)],
        NOW - 10,
        NOW + 3_600,
    );
    // Control: the hybrid approver passes.
    approval_check(
        &d,
        &approve(&approver, Kind::Hybrid, &d, 1),
        &principals,
        NO_KEYS,
        false,
    )
    .unwrap();
    // The same identity's pure key is not on the list.
    assert_eq!(
        approval_check(
            &d,
            &approve(&approver, Kind::Pure, &d, 2),
            &principals,
            NO_KEYS,
            false
        ),
        Err(AuthError::NotAuthorised)
    );
}

/// A pure key can name its own hybrid form as successor, the upgrade path,
/// because the two forms are different keys.
#[test]
fn a_pure_key_can_name_its_hybrid_form_as_successor_and_a_key_cannot_succeed_itself() {
    let owner = party(1);
    let s = owner
        .holder(Kind::Pure)
        .name_successor(owner.key(Kind::Hybrid), NOW);
    verify_succession(&s, AUDIENCE, false).unwrap();
    for kind in KINDS {
        let same = owner.holder(kind).name_successor(owner.key(kind), NOW);
        assert_eq!(
            verify_succession(&same, AUDIENCE, false),
            Err(AuthError::Malformed),
            "{kind:?}"
        );
    }
}

// ---- JSON of the other statement types carries the algorithm ---------------------

#[test]
fn json_names_the_algorithm_in_the_alg_member() {
    let (owner, agent) = (party(1), party(2));
    let d = delegation(&owner, &agent, Kind::Hybrid);
    let json = serde_json::to_value(&d).unwrap();
    assert_eq!(json["alg"], "ML-DSA-65-ES256");
    let json = serde_json::to_value(delegation(&owner, &agent, Kind::Pure)).unwrap();
    assert_eq!(json["alg"], "ML-DSA-65");
    let s: StepUpProof = owner
        .holder(Kind::Hybrid)
        .step_up([1; 32], NOW, 60, [2; 32]);
    assert_eq!(serde_json::to_value(&s).unwrap()["alg"], "ML-DSA-65-ES256");
    let r: Revocation = owner.holder(Kind::Pure).revoke_self(NOW);
    assert_eq!(serde_json::to_value(&r).unwrap()["alg"], "ML-DSA-65");
    let su: Succession = owner
        .holder(Kind::Pure)
        .name_successor(agent.key(Kind::Pure), NOW);
    assert_eq!(serde_json::to_value(&su).unwrap()["alg"], "ML-DSA-65");
}

// ---- custom revoked-key stores answer with the typed half ---------------------------

/// A closure that stores a revoked pure key and compares `as_bytes()`, as the
/// trait documents for a store of halves.
#[test]
fn a_closure_comparing_as_bytes_against_a_stored_pure_key_works() {
    let owner = party(1);
    let stored = owner.key(Kind::Pure);
    let by_bytes = |h: MlDsaHalf<'_>| h.as_bytes() == stored.as_slice();
    // Both forms of the identity are refused.
    for signing in KINDS {
        let login = owner.holder(signing).login([1; 32], NOW - 5, 60);
        assert_eq!(
            login_check(&login, &by_bytes, false),
            Err(AuthError::Revoked),
            "{signing:?}"
        );
    }
    // Control: a closure over an unrelated pure key refuses neither.
    let unrelated = party(8).key(Kind::Pure);
    let by_other = |h: MlDsaHalf<'_>| h.as_bytes() == unrelated.as_slice();
    for signing in KINDS {
        let login = owner.holder(signing).login([2; 32], NOW - 5, 60);
        login_check(&login, &by_other, false).unwrap();
    }
}

/// A closure that stores a revoked hybrid key and answers with `matches`.
#[test]
fn a_closure_using_matches_against_a_stored_hybrid_key_works() {
    let owner = party(1);
    let stored = owner.key(Kind::Hybrid);
    assert_eq!(stored.len(), ES256_COMPOSITE_KEY_LEN);
    let by_matches = |h: MlDsaHalf<'_>| h.matches(&stored);
    for signing in KINDS {
        let login = owner.holder(signing).login([1; 32], NOW - 5, 60);
        assert_eq!(
            login_check(&login, &by_matches, false),
            Err(AuthError::Revoked),
            "{signing:?}"
        );
    }
    // Control: an unrelated stored hybrid key refuses neither.
    let unrelated = party(8).key(Kind::Hybrid);
    let by_other = |h: MlDsaHalf<'_>| h.matches(&unrelated);
    for signing in KINDS {
        let login = owner.holder(signing).login([2; 32], NOW - 5, 60);
        login_check(&login, &by_other, false).unwrap();
    }
}

/// `matches` takes only keys of a valid length: a stored key that is the half
/// plus other bytes, or a truncation of it, is not a match.
#[test]
fn matches_refuses_a_stored_key_of_any_other_length() {
    let owner = party(1);
    let hybrid = owner.key(Kind::Hybrid);
    let seen = std::cell::RefCell::new(Vec::new());
    let probe = |h: MlDsaHalf<'_>| {
        assert_eq!(h.as_bytes().len(), ML_DSA_65_KEY_LEN);
        let mut r = seen.borrow_mut();
        r.push(h.matches(&hybrid));
        r.push(h.matches(&hybrid[..ML_DSA_65_KEY_LEN]));
        r.push(h.matches(&hybrid[..ML_DSA_65_KEY_LEN - 1]));
        r.push(h.matches(&hybrid[..ML_DSA_65_KEY_LEN + 1]));
        r.push(h.matches(&[]));
        false
    };
    login_check(
        &owner.holder(Kind::Pure).login([3; 32], NOW - 5, 60),
        &probe,
        false,
    )
    .unwrap();
    // 2,017 and 1,952 bytes match; 1,951, 1,953 and 0 do not.
    assert_eq!(*seen.borrow(), vec![true, true, false, false, false]);
}
