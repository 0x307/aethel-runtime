//! Values built from fixed seeds, shared by `wire_binary.rs` and the
//! generator in `gen_vectors.rs`, so the committed vectors and the test that
//! checks them cannot describe different values.

#![allow(dead_code)]

use aethel_auth::{Approval, Bounds, Delegation, DelegationRevocation, Holder, LoginProof};
use aethel_core::signing::Identity;

pub const AUDIENCE: &[u8] = b"https://pay.example.com";

pub fn identity(seed: u8) -> Identity {
    Identity::generate(&[seed; 32]).expect("32 bytes of entropy")
}

/// The P-256 key of the party whose identity seed is `seed`.
pub fn es256(seed: u8) -> p256::SecretKey {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8).wrapping_add(0x80);
    }
    p256::SecretKey::from_slice(&d).expect("a scalar in range")
}

/// Which algorithm a set of values is signed with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// `ML-DSA-65`: 1,952-byte keys everywhere.
    Pure,
    /// `ML-DSA-65-ES256`: 2,017-byte keys everywhere, delegate and approvers
    /// included.
    Hybrid,
}

/// The key a party is known by under `kind`.
pub fn key_of(kind: Kind, seed: u8) -> Vec<u8> {
    let id = identity(seed);
    match kind {
        Kind::Pure => id.public_key(),
        Kind::Hybrid => id.composite_public_key(&es256(seed)).as_bytes().to_vec(),
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

pub enum Value {
    Delegation(Delegation),
    Login(LoginProof),
    Approval(Approval),
    Revocation(DelegationRevocation),
}

impl Value {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Value::Delegation(v) => v.to_bytes(),
            Value::Login(v) => v.to_bytes(),
            Value::Approval(v) => v.to_bytes(),
            Value::Revocation(v) => v.to_bytes(),
        }
    }

    /// The delegation's id, for a delegation value.
    pub fn delegation_id(&self) -> Option<[u8; 32]> {
        match self {
            Value::Delegation(v) => Some(v.id()),
            _ => None,
        }
    }

    /// Decode `bytes` as this value's type and compare with `self`.
    pub fn decodes_from(&self, bytes: &[u8]) -> bool {
        match self {
            Value::Delegation(v) => Delegation::from_bytes(bytes).as_ref() == Ok(v),
            Value::Login(v) => LoginProof::from_bytes(bytes).as_ref() == Ok(v),
            Value::Approval(v) => Approval::from_bytes(bytes).as_ref() == Ok(v),
            Value::Revocation(v) => DelegationRevocation::from_bytes(bytes).as_ref() == Ok(v),
        }
    }
}

/// Two values per type: one minimal, one with every optional field set. A
/// delegation revocation has no optional field, so its two differ in value.
/// Delegations that name approvers, and an approval by a named approver, are
/// added to the list.
pub fn values() -> Vec<(&'static str, &'static str, Value)> {
    values_of(Kind::Pure)
}

/// The same values, signed hybrid.
pub fn values_hybrid() -> Vec<(&'static str, &'static str, Value)> {
    values_of(Kind::Hybrid)
}

pub fn values_of(kind: Kind) -> Vec<(&'static str, &'static str, Value)> {
    let holder_for = |seed: u8| {
        let id = Box::leak(Box::new(identity(seed)));
        match kind {
            Kind::Pure => Holder::new(id, AUDIENCE),
            Kind::Hybrid => Holder::new_hybrid(id, Box::leak(Box::new(es256(seed))), AUDIENCE),
        }
    };
    let holder = holder_for(0x11);
    let delegate_key = key_of(kind, 0x22);
    let (key_a, key_b, key_c) = (key_of(kind, 0x55), key_of(kind, 0x66), key_of(kind, 0x77));
    let (nb, exp) = (1_800_000_000, 1_800_003_600);

    let d_one = holder.delegate_to_with_approvers(
        delegate_key.clone(),
        Bounds::default(),
        vec![key_a.clone()],
        nb,
        exp,
    );
    let d_approvers = holder.delegate_to_with_approvers(
        delegate_key.clone(),
        Bounds {
            actions: vec![b"pay".to_vec(), b"refund".to_vec(), b"read".to_vec()],
            max_per_invocation: Some(10_000),
            max_total: Some(20_000),
            window_secs: Some(86_400),
            approval_required_above: Some(100),
            approvers: Vec::new(),
        },
        vec![key_a.clone(), key_b.clone(), key_c.clone()],
        nb,
        exp,
    );
    let a_by_approver = holder_for(0x55).approve(
        &d_approvers,
        &[0x45; 32],
        b"refund",
        1_000,
        [0x46; 32],
        nb,
        60,
    );

    let d_min = holder.delegate_to(delegate_key.clone(), Bounds::default(), nb, exp);
    let d_full = holder.delegate_to(
        delegate_key.clone(),
        Bounds {
            actions: vec![b"pay".to_vec(), b"refund".to_vec(), b"read".to_vec()],
            max_per_invocation: Some(10_000),
            max_total: Some(20_000),
            window_secs: Some(86_400),
            approval_required_above: Some(100),
            approvers: Vec::new(),
        },
        nb,
        exp,
    );

    let l_min = holder.login([0x31; 32], nb, 60);
    let mut l_full = holder.login_for_request([0x32; 32], nb, 60, [0x33; 32]);
    // Not re-signed: wire vectors check encoding, not the signature.
    l_full.session_commitment = Some([0x34; 32]);

    let a_min = holder.approve(&d_min, &[0x41; 32], b"pay", 0, [0x42; 32], nb, 60);
    let a_full = holder.approve(
        &d_full,
        &[0x43; 32],
        b"refund-large",
        u128::MAX,
        [0x44; 32],
        nb,
        60,
    );

    // Appended after the 0.4.0 AUTH4-02 vectors, so those keep their place.
    let r_min = holder.revoke_delegation(&d_min, nb);
    let r_full = holder.revoke_delegation(&d_full, u64::MAX);

    vec![
        ("delegation_minimal", "delegation", Value::Delegation(d_min)),
        ("delegation_full", "delegation", Value::Delegation(d_full)),
        ("login_minimal", "login_proof", Value::Login(l_min)),
        ("login_full", "login_proof", Value::Login(l_full)),
        ("approval_minimal", "approval", Value::Approval(a_min)),
        ("approval_full", "approval", Value::Approval(a_full)),
        (
            "delegation_revocation_minimal",
            "delegation_revocation",
            Value::Revocation(r_min),
        ),
        (
            "delegation_revocation_full",
            "delegation_revocation",
            Value::Revocation(r_full),
        ),
        (
            "delegation_one_approver",
            "delegation",
            Value::Delegation(d_one),
        ),
        (
            "delegation_three_approvers",
            "delegation",
            Value::Delegation(d_approvers),
        ),
        (
            "approval_by_named_approver",
            "approval",
            Value::Approval(a_by_approver),
        ),
    ]
}
