//! The canonical binary encoding, and the older fixtures it must refuse.
//!
//! Every refusal has its control beside it (the unmodified encoding decodes),
//! and every vector comparison has a control that flips one byte.

mod common;

use aethel_auth::{
    verify_delegation, Approval, AuthError, Bounds, Delegation, DelegationRevocation, LoginProof,
};
use common::{hex, unhex, values, values_of, Kind, Value, AUDIENCE};

const V0_3: &str = include_str!("vectors/v0_3_delegations.json");
const WIRE_V1: &str = include_str!("vectors/wire_v1.json");
const WIRE_V2: &str = include_str!("vectors/wire_v2.json");
const WIRE_V3: &str = include_str!("vectors/wire_v3.json");

// ---- older fixtures are refused ---------------------------------------------

/// The 0.5 twin of every fixture below: the same seeds and shape, built by
/// this version, decode and verify. Without it a "refused" result could mean
/// the harness is broken.
#[test]
fn control_the_current_twin_of_each_older_fixture_decodes_and_verifies() {
    let built = values();
    for name in [
        "delegation_minimal",
        "delegation_full",
        "delegation_three_approvers",
    ] {
        let (_, _, value) = built.iter().find(|(n, _, _)| *n == name).unwrap();
        let Value::Delegation(d) = value else {
            panic!("{name} is not a delegation")
        };
        assert_eq!(Delegation::from_bytes(&d.to_bytes()).as_ref(), Ok(d));
        verify_delegation(d, AUDIENCE, 1_800_000_010, false).unwrap();
    }
}

/// 0.3 delegations (JSON, with no `alg`) do not decode, and with the algorithm
/// added by hand their signatures, made over different bytes, do not verify.
#[test]
fn v0_3_delegations_are_refused() {
    let doc: serde_json::Value = serde_json::from_str(V0_3).unwrap();
    let verify_at = doc["verify_at"].as_u64().unwrap();
    let entries = doc["delegations"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    for e in entries {
        assert!(
            serde_json::from_value::<Delegation>(e["json"].clone()).is_err(),
            "{}: decoded without an alg",
            e["name"]
        );
        let mut json = e["json"].clone();
        json["alg"] = serde_json::Value::String("ML-DSA-65".into());
        let d: Delegation = serde_json::from_value(json).unwrap();
        assert_eq!(
            verify_delegation(&d, AUDIENCE, verify_at, false),
            Err(AuthError::BadSignature),
            "{}",
            e["name"]
        );
        // The recorded 0.3 signed bytes are not what 0.5 signs for the same
        // terms.
        assert_ne!(
            hex(&d.signing_input()),
            e["signing_input_hex"].as_str().unwrap()
        );
    }
}

/// Control: with the JSON `alg` member present but wrong-valued, the same
/// document is refused by the decoder, not skipped.
#[test]
fn a_v0_3_delegation_with_an_unknown_alg_is_refused() {
    let doc: serde_json::Value = serde_json::from_str(V0_3).unwrap();
    for e in doc["delegations"].as_array().unwrap() {
        let mut json = e["json"].clone();
        json["alg"] = serde_json::Value::String("ES256".into());
        assert!(serde_json::from_value::<Delegation>(json).is_err());
    }
}

fn is_refused_at_the_header(
    tag_decodes: impl Fn(&[u8]) -> Result<(), AuthError>,
    hex_in_file: &str,
) {
    let bytes = unhex(hex_in_file);
    assert_eq!(tag_decodes(&bytes), Err(AuthError::Malformed));
}

fn decode_as(kind: &str, bytes: &[u8]) -> Result<(), AuthError> {
    match kind {
        "delegation" => Delegation::from_bytes(bytes).map(|_| ()),
        "login_proof" => LoginProof::from_bytes(bytes).map(|_| ()),
        "approval" => Approval::from_bytes(bytes).map(|_| ()),
        "delegation_revocation" => DelegationRevocation::from_bytes(bytes).map(|_| ()),
        other => panic!("unknown kind {other}"),
    }
}

#[test]
fn wire_v1_vectors_are_refused() {
    let doc: serde_json::Value = serde_json::from_str(WIRE_V1).unwrap();
    let entries = doc["vectors"].as_array().unwrap();
    assert_eq!(entries.len(), 8, "two per type");
    for entry in entries {
        let kind = entry["type"].as_str().unwrap();
        let h = entry["hex"].as_str().unwrap();
        assert_eq!(unhex(h)[1], 0x01, "{}: a version 1 header", entry["name"]);
        is_refused_at_the_header(|b| decode_as(kind, b), h);
    }
}

#[test]
fn wire_v2_vectors_are_refused() {
    let doc: serde_json::Value = serde_json::from_str(WIRE_V2).unwrap();
    let entries = doc["vectors"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    for entry in entries {
        let kind = entry["type"].as_str().unwrap();
        let h = entry["hex"].as_str().unwrap();
        // Delegations carry version 2; the approval by a named approver was
        // version 1. Neither is 3.
        assert_ne!(unhex(h)[1], 0x03, "{}", entry["name"]);
        is_refused_at_the_header(|b| decode_as(kind, b), h);
    }
}

/// The refusal is the version byte and nothing else: the same recorded bytes
/// with their version rewritten to 3 fail on a later check, so a decoder that
/// ignored the version would still not read them.
#[test]
fn old_bytes_relabelled_as_version_3_are_still_refused() {
    for doc in [WIRE_V1, WIRE_V2] {
        let doc: serde_json::Value = serde_json::from_str(doc).unwrap();
        for entry in doc["vectors"].as_array().unwrap() {
            let kind = entry["type"].as_str().unwrap();
            let mut bytes = unhex(entry["hex"].as_str().unwrap());
            bytes[1] = 0x03;
            assert!(decode_as(kind, &bytes).is_err(), "{}", entry["name"]);
        }
    }
}

// ---- committed 0.5 vectors ------------------------------------------------------

fn kind_named(alg: &str) -> Kind {
    match alg {
        "ML-DSA-65" => Kind::Pure,
        "ML-DSA-65-ES256" => Kind::Hybrid,
        other => panic!("unknown alg {other}"),
    }
}

/// Whether the committed entry matches the value built from its seeds: bytes,
/// decode, and for a delegation the id.
fn v3_entry_holds(value: &Value, entry: &serde_json::Value, hex_in_file: &str) -> bool {
    let bytes = unhex(hex_in_file);
    let id_ok = match (value.delegation_id(), entry.get("id_hex")) {
        (Some(id), Some(recorded)) => hex(&id) == recorded.as_str().unwrap(),
        (None, None) => true,
        _ => false,
    };
    id_ok && value.to_bytes() == bytes && value.decodes_from(&bytes)
}

/// The vectors are recomputed here from fixed seeds, for both algorithms,
/// and every byte and id must match.
#[test]
fn wire_v3_vectors_are_recomputed_and_match() {
    let doc: serde_json::Value = serde_json::from_str(WIRE_V3).unwrap();
    assert_eq!(doc["wire_version"], 3);
    let entries = doc["vectors"].as_array().unwrap();
    let mut built = Vec::new();
    for kind in [Kind::Pure, Kind::Hybrid] {
        built.extend(values_of(kind).into_iter().map(|v| (kind, v)));
    }
    assert_eq!(entries.len(), built.len());
    assert_eq!(built.len(), 2 * 11, "every value, both algorithms");
    for (entry, (kind, (name, ty, value))) in entries.iter().zip(built.iter()) {
        assert_eq!(entry["name"], *name);
        assert_eq!(entry["type"], *ty);
        assert_eq!(kind_named(entry["alg"].as_str().unwrap()), *kind);
        assert!(
            v3_entry_holds(value, entry, entry["hex"].as_str().unwrap()),
            "{name} {kind:?}"
        );
        // The header names the algorithm the entry says.
        let bytes = unhex(entry["hex"].as_str().unwrap());
        assert_eq!(bytes[1], 0x03);
        assert_eq!(
            bytes[2],
            if *kind == Kind::Pure { 0x01 } else { 0x02 },
            "{name}"
        );
    }
}

/// Control: one changed byte in the file's hex, and one in a recorded id, each
/// make the check fail.
#[test]
fn a_changed_byte_in_a_wire_v3_vector_or_id_fails() {
    let doc: serde_json::Value = serde_json::from_str(WIRE_V3).unwrap();
    let mut built = Vec::new();
    for kind in [Kind::Pure, Kind::Hybrid] {
        built.extend(values_of(kind));
    }
    for (entry, (name, _, value)) in doc["vectors"].as_array().unwrap().iter().zip(built.iter()) {
        let mut bytes = unhex(entry["hex"].as_str().unwrap());
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        assert!(!v3_entry_holds(value, entry, &hex(&bytes)), "{name} hex");
        if let Some(id) = entry["id_hex"].as_str() {
            let mut id = unhex(id);
            id[3] ^= 0x01;
            let mut tampered = entry.clone();
            tampered["id_hex"] = serde_json::Value::String(hex(&id));
            assert!(
                !v3_entry_holds(value, &tampered, entry["hex"].as_str().unwrap()),
                "{name} id"
            );
        }
    }
}

/// Every hybrid value decodes, re-encodes to the same bytes, and cut anywhere
/// is refused.
#[test]
fn hybrid_encodings_are_canonical_and_strict() {
    for (name, ty, value) in values_of(Kind::Hybrid) {
        let bytes = value.to_bytes();
        assert!(value.decodes_from(&bytes), "{name}");
        assert_eq!(decode_as(ty, &bytes), Ok(()), "{name}");
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            decode_as(ty, &trailing),
            Err(AuthError::Malformed),
            "{name}"
        );
        for n in (0..bytes.len()).step_by(211).chain([bytes.len() - 1]) {
            assert!(decode_as(ty, &bytes[..n]).is_err(), "{name} cut at {n}");
        }
    }
}

// ---- strict decoding ---------------------------------------------------------

/// A signer key of the length a pure `ML-DSA-65` statement carries.
fn key() -> Vec<u8> {
    vec![7u8; 1_952]
}

/// A hand-built envelope, so a test can put a defect inside the signed block.
/// Version 3, algorithm `ML-DSA-65`; `body` is the signed block after its
/// leading `alg` byte.
fn envelope(tag: u8, signer: &[u8], body: &[u8], sig: &[u8]) -> Vec<u8> {
    envelope_with(tag, 0x03, 0x01, signer, 0x01, body, sig)
}

fn envelope_with(
    tag: u8,
    version: u8,
    alg: u8,
    signer: &[u8],
    signed_alg: u8,
    body: &[u8],
    sig: &[u8],
) -> Vec<u8> {
    let mut signed = vec![signed_alg];
    signed.extend_from_slice(body);
    let mut out = vec![tag, version, alg];
    for part in [signer, &signed[..], sig] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn lp(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// A login's signed block with a commitment of `commitment_len` bytes.
fn login_with_commitment_len(commitment_len: usize) -> Vec<u8> {
    let mut body = Vec::new();
    lp(&mut body, b"aud");
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(&2u64.to_be_bytes());
    lp(&mut body, &[7u8; 32]);
    lp(&mut body, &vec![9u8; commitment_len]);
    envelope(0x02, &key(), &body, b"sig")
}

fn sample(name: &str) -> Vec<u8> {
    values()
        .into_iter()
        .find(|(n, _, _)| *n == name)
        .unwrap()
        .2
        .to_bytes()
}

/// Where the signed block starts: after the three header bytes, the signer
/// block and the signed block's own length prefix. The block begins with the
/// `alg` byte.
fn offset_of_signed(bytes: &[u8]) -> usize {
    let signer_len = u32::from_be_bytes(bytes[3..7].try_into().unwrap()) as usize;
    3 + 4 + signer_len + 4
}

#[test]
fn control_the_unmodified_encodings_decode() {
    assert!(Delegation::from_bytes(&sample("delegation_minimal")).is_ok());
    assert!(Delegation::from_bytes(&sample("delegation_full")).is_ok());
    assert!(LoginProof::from_bytes(&sample("login_minimal")).is_ok());
    assert!(LoginProof::from_bytes(&sample("login_full")).is_ok());
    assert!(Approval::from_bytes(&sample("approval_minimal")).is_ok());
    assert!(Approval::from_bytes(&sample("approval_full")).is_ok());
    assert!(LoginProof::from_bytes(&login_with_commitment_len(32)).is_ok());
    assert!(LoginProof::from_bytes(&login_with_commitment_len(0)).is_ok());
}

#[test]
fn one_trailing_byte_is_refused() {
    let mut b = sample("delegation_full");
    b.push(0);
    assert_eq!(Delegation::from_bytes(&b), Err(AuthError::Malformed));
    let mut b = sample("login_full");
    b.push(0);
    assert_eq!(LoginProof::from_bytes(&b), Err(AuthError::Malformed));
    let mut b = sample("approval_full");
    b.push(0);
    assert_eq!(Approval::from_bytes(&b), Err(AuthError::Malformed));
}

#[test]
fn bytes_left_inside_the_signed_block_are_refused() {
    // A valid delegation, with one extra byte inside `signed` and the outer
    // lengths made consistent, so only the inner check can catch it.
    let b = sample("delegation_minimal");
    let at = offset_of_signed(&b);
    let signed_len = u32::from_be_bytes(b[at - 4..at].try_into().unwrap()) as usize;
    let signer = &b[7..at - 4];
    // The block after its leading alg byte.
    let mut body = b[at + 1..at + signed_len].to_vec();
    let sig = &b[at + signed_len + 4..];
    body.push(0);
    let padded = envelope(0x01, signer, &body, sig);
    assert_eq!(Delegation::from_bytes(&padded), Err(AuthError::Malformed));
    // Control: the same rebuild without the extra byte is the original and
    // decodes.
    body.pop();
    let ok = envelope(0x01, signer, &body, sig);
    assert_eq!(ok, b);
    assert!(Delegation::from_bytes(&ok).is_ok());
}

#[test]
fn a_truncated_signature_is_refused() {
    let b = sample("approval_full");
    assert_eq!(
        Approval::from_bytes(&b[..b.len() - 1]),
        Err(AuthError::Malformed)
    );
}

#[test]
fn an_unknown_tag_is_refused() {
    let mut b = sample("delegation_full");
    b[0] = 0x09;
    assert_eq!(Delegation::from_bytes(&b), Err(AuthError::Malformed));
}

#[test]
fn another_types_tag_is_refused() {
    // Delegation bytes are not a login proof, nor the reverse.
    assert_eq!(
        LoginProof::from_bytes(&sample("delegation_full")),
        Err(AuthError::Malformed)
    );
    assert_eq!(
        Delegation::from_bytes(&sample("login_full")),
        Err(AuthError::Malformed)
    );
}

#[test]
fn every_version_but_3_is_refused() {
    for v in [0x00u8, 0x01, 0x02, 0x04, 0xFF] {
        for name in [
            "delegation_full",
            "login_full",
            "approval_full",
            "delegation_revocation_full",
        ] {
            let mut b = sample(name);
            b[1] = v;
            assert_eq!(
                decode_as(kind_of(name), &b),
                Err(AuthError::Malformed),
                "{name} v{v}"
            );
        }
    }
    // Control: version 3 is what they carry.
    assert_eq!(sample("delegation_full")[1], 0x03);
    assert!(Delegation::from_bytes(&sample("delegation_full")).is_ok());
}

fn kind_of(name: &str) -> &'static str {
    if name.starts_with("delegation_revocation") {
        "delegation_revocation"
    } else if name.starts_with("delegation") {
        "delegation"
    } else if name.starts_with("login") {
        "login_proof"
    } else {
        "approval"
    }
}

#[test]
fn an_option_flag_of_2_is_refused() {
    // The full delegation, so a flag of 2 is followed by enough bytes to be
    // misread as "present" by a decoder that only checks for non-zero.
    let mut b = sample("delegation_full");
    let at = offset_of_signed(&b);
    let signed_len = u32::from_be_bytes(b[at - 4..at].try_into().unwrap()) as usize;
    // Three flagged u128 (17 bytes each) and one flagged u64 (9) come before
    // the u32 approver count that ends the block.
    let first_flag = at + signed_len - 4 - (3 * 17 + 9);
    assert_eq!(b[first_flag], 1);
    b[first_flag] = 2;
    assert_eq!(Delegation::from_bytes(&b), Err(AuthError::Malformed));
}

#[test]
fn a_session_commitment_of_length_31_is_refused() {
    assert_eq!(
        LoginProof::from_bytes(&login_with_commitment_len(31)),
        Err(AuthError::Malformed)
    );
}

#[test]
fn a_length_prefix_of_u32_max_is_refused() {
    // The signer's length, then the signed block's, then the signature's.
    let b = sample("login_full");
    let at = offset_of_signed(&b);
    let signed_len = u32::from_be_bytes(b[at - 4..at].try_into().unwrap()) as usize;
    for prefix in [3, at - 4, at + signed_len] {
        let mut m = b.clone();
        m[prefix..prefix + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(LoginProof::from_bytes(&m), Err(AuthError::Malformed));
    }
}

#[test]
fn an_action_count_of_u32_max_is_refused() {
    let mut body = Vec::new();
    lp(&mut body, &key());
    lp(&mut body, b"aud");
    body.extend_from_slice(&1u64.to_be_bytes());
    body.extend_from_slice(&2u64.to_be_bytes());
    body.extend_from_slice(&u32::MAX.to_be_bytes());
    body.extend_from_slice(&[0, 0, 0, 0]);
    let b = envelope(0x01, &key(), &body, b"sig");
    assert_eq!(Delegation::from_bytes(&b), Err(AuthError::Malformed));
}

#[test]
fn a_nonce_that_is_not_32_bytes_is_refused() {
    let mut body = Vec::new();
    lp(&mut body, b"aud");
    body.extend_from_slice(&[0u8; 16]);
    lp(&mut body, &[7u8; 31]);
    lp(&mut body, &[]);
    let b = envelope(0x02, &key(), &body, b"sig");
    assert_eq!(LoginProof::from_bytes(&b), Err(AuthError::Malformed));
}

#[test]
fn a_request_digest_that_is_not_32_bytes_is_refused() {
    for digest_len in [0usize, 31, 33] {
        let mut body = Vec::new();
        lp(&mut body, b"aud");
        body.extend_from_slice(&[0u8; 16]);
        lp(&mut body, &[7u8; 32]);
        lp(&mut body, &[]);
        lp(&mut body, &vec![5u8; digest_len]);
        let b = envelope(0x02, &key(), &body, b"sig");
        assert_eq!(LoginProof::from_bytes(&b), Err(AuthError::Malformed));
    }
}

#[test]
fn an_approval_with_a_short_delegation_id_is_refused() {
    let mut body = Vec::new();
    lp(&mut body, b"aud");
    body.extend_from_slice(&[0u8; 16]);
    lp(&mut body, &[1u8; 32]);
    lp(&mut body, &[2u8; 31]);
    lp(&mut body, &[3u8; 32]);
    lp(&mut body, b"pay");
    body.extend_from_slice(&0u128.to_be_bytes());
    let b = envelope(0x03, &key(), &body, b"sig");
    assert_eq!(Approval::from_bytes(&b), Err(AuthError::Malformed));
}

#[test]
fn every_prefix_of_a_valid_encoding_is_refused() {
    for name in ["delegation_full", "login_full", "approval_full"] {
        let b = sample(name);
        for n in (0..b.len()).step_by(97).chain([b.len() - 1]) {
            let cut = &b[..n];
            assert!(
                Delegation::from_bytes(cut).is_err()
                    && LoginProof::from_bytes(cut).is_err()
                    && Approval::from_bytes(cut).is_err(),
                "{name} cut at {n}"
            );
        }
    }
}

// ---- canonical in both directions ------------------------------------------

#[test]
fn encoding_is_canonical_both_ways() {
    for (name, _, value) in values() {
        let bytes = value.to_bytes();
        assert!(value.decodes_from(&bytes), "{name}: from(to(x)) == x");
    }
    let d = Delegation::from_bytes(&sample("delegation_full")).unwrap();
    assert_eq!(d.to_bytes(), sample("delegation_full"));
    let l = LoginProof::from_bytes(&sample("login_full")).unwrap();
    assert_eq!(l.to_bytes(), sample("login_full"));
    let a = Approval::from_bytes(&sample("approval_full")).unwrap();
    assert_eq!(a.to_bytes(), sample("approval_full"));
}

#[test]
fn some_zero_and_none_encode_differently_and_survive() {
    let zero = Bounds {
        max_per_invocation: Some(0),
        ..Bounds::default()
    };
    let mut a = Delegation::from_bytes(&sample("delegation_minimal")).unwrap();
    let mut b = a.clone();
    a.bounds = Bounds::default();
    b.bounds = zero;
    assert_ne!(a.to_bytes(), b.to_bytes());
    assert_eq!(Delegation::from_bytes(&b.to_bytes()).unwrap(), b);
}

// ---- DelegationRevocation (tag 0x04) ------------------------------------------

/// A revocation's signed block, with `id_len` bytes for the delegation id.
fn revocation_with_id_len(id_len: usize) -> Vec<u8> {
    let mut body = Vec::new();
    lp(&mut body, b"aud");
    lp(&mut body, &vec![5u8; id_len]);
    body.extend_from_slice(&1u64.to_be_bytes());
    envelope(0x04, &key(), &body, b"sig")
}

#[test]
fn control_the_unmodified_revocation_encodings_decode() {
    assert!(DelegationRevocation::from_bytes(&sample("delegation_revocation_minimal")).is_ok());
    assert!(DelegationRevocation::from_bytes(&sample("delegation_revocation_full")).is_ok());
    assert!(DelegationRevocation::from_bytes(&revocation_with_id_len(32)).is_ok());
}

#[test]
fn a_revocation_uses_tag_4_version_3_and_holds_its_signed_bytes() {
    let rev = DelegationRevocation::from_bytes(&sample("delegation_revocation_full")).unwrap();
    let bytes = rev.to_bytes();
    assert_eq!(&bytes[..3], &[0x04, 0x03, rev.alg.byte()]);
    let at = offset_of_signed(&bytes);
    let signed = rev.signing_input();
    assert_eq!(signed[0], rev.alg.byte(), "the block starts with alg");
    assert_eq!(&bytes[at..at + signed.len()], &signed[..]);
    assert_eq!(&bytes[at - 4..at], &(signed.len() as u32).to_be_bytes());
}

#[test]
fn a_revocation_id_that_is_not_32_bytes_is_refused() {
    assert_eq!(
        DelegationRevocation::from_bytes(&revocation_with_id_len(31)),
        Err(AuthError::Malformed)
    );
    assert_eq!(
        DelegationRevocation::from_bytes(&revocation_with_id_len(33)),
        Err(AuthError::Malformed)
    );
}

#[test]
fn revocation_bytes_with_a_defect_are_refused() {
    let good = sample("delegation_revocation_full");

    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        DelegationRevocation::from_bytes(&trailing),
        Err(AuthError::Malformed)
    );

    let mut truncated = good.clone();
    truncated.pop();
    assert_eq!(
        DelegationRevocation::from_bytes(&truncated),
        Err(AuthError::Malformed)
    );

    let mut bad_tag = good.clone();
    bad_tag[0] = 0x09;
    assert_eq!(
        DelegationRevocation::from_bytes(&bad_tag),
        Err(AuthError::Malformed)
    );

    let mut bad_version = good.clone();
    bad_version[1] = 0x02;
    assert_eq!(
        DelegationRevocation::from_bytes(&bad_version),
        Err(AuthError::Malformed)
    );

    let mut huge = good.clone();
    huge[3..7].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        DelegationRevocation::from_bytes(&huge),
        Err(AuthError::Malformed)
    );

    // Bytes inside the signed block beyond what the type defines.
    let at = offset_of_signed(&good);
    let signed_len = u32::from_be_bytes(good[at - 4..at].try_into().unwrap()) as usize;
    let signer = &good[7..at - 4];
    let mut body = good[at + 1..at + signed_len].to_vec();
    body.push(0);
    assert_eq!(
        DelegationRevocation::from_bytes(&envelope(0x04, signer, &body, b"sig")),
        Err(AuthError::Malformed)
    );
}

#[test]
fn a_revocation_is_not_any_other_type_and_the_reverse() {
    let rev = sample("delegation_revocation_full");
    assert_eq!(Delegation::from_bytes(&rev), Err(AuthError::Malformed));
    assert_eq!(LoginProof::from_bytes(&rev), Err(AuthError::Malformed));
    assert_eq!(Approval::from_bytes(&rev), Err(AuthError::Malformed));
    for other in ["delegation_full", "login_full", "approval_full"] {
        assert_eq!(
            DelegationRevocation::from_bytes(&sample(other)),
            Err(AuthError::Malformed),
            "{other}"
        );
    }
}

#[test]
fn every_prefix_of_a_revocation_encoding_is_refused() {
    let good = sample("delegation_revocation_full");
    for n in 0..good.len() {
        assert_eq!(
            DelegationRevocation::from_bytes(&good[..n]),
            Err(AuthError::Malformed),
            "{n}"
        );
    }
}

// ---- delegations that name approvers -----------------------------------------

/// The parts of a valid minimal delegation: signer, the signed block after
/// its `alg` byte, signature.
fn minimal_parts() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let b = sample("delegation_minimal");
    let at = offset_of_signed(&b);
    let signer_len = u32::from_be_bytes(b[3..7].try_into().unwrap()) as usize;
    let signed_len = u32::from_be_bytes(b[at - 4..at].try_into().unwrap()) as usize;
    (
        b[7..7 + signer_len].to_vec(),
        b[at + 1..at + signed_len].to_vec(),
        b[at + signed_len + 4..].to_vec(),
    )
}

#[test]
fn a_delegation_with_approvers_has_one_layout_and_holds_its_signed_bytes() {
    for name in ["delegation_one_approver", "delegation_three_approvers"] {
        let b = sample(name);
        assert_eq!(&b[..2], &[0x01, 0x03], "{name}");
        let d = Delegation::from_bytes(&b).unwrap();
        assert!(!d.bounds.approvers.is_empty());
        let at = offset_of_signed(&b);
        let signed = d.signing_input();
        assert_eq!(&b[at..at + signed.len()], &signed[..], "{name}");
        assert_eq!(d.to_bytes(), b, "{name}: canonical");
    }
    // No approvers is the same layout with a count of 0: nothing else changes
    // the version byte.
    let none = sample("delegation_minimal");
    assert_eq!(&none[..2], &[0x01, 0x03]);
    let (_, base, _) = minimal_parts();
    assert_eq!(&base[base.len() - 4..], &0u32.to_be_bytes());
}

#[test]
fn control_the_unmodified_approver_encodings_decode() {
    assert!(Delegation::from_bytes(&sample("delegation_one_approver")).is_ok());
    assert!(Delegation::from_bytes(&sample("delegation_three_approvers")).is_ok());
    assert!(Approval::from_bytes(&sample("approval_by_named_approver")).is_ok());
}

/// The approver count is not trusted for allocation: a count the remaining
/// bytes cannot satisfy is refused before a buffer is made.
#[test]
fn an_approver_count_the_input_cannot_hold_is_refused() {
    let (signer, base, sig) = minimal_parts();
    // `base` ends with the count 0; the others claim approvers that are not
    // there.
    let stem = &base[..base.len() - 4];
    for count in [u32::MAX, 2, 1] {
        let mut body = stem.to_vec();
        body.extend_from_slice(&count.to_be_bytes());
        assert_eq!(
            Delegation::from_bytes(&envelope(0x01, &signer, &body, &sig)),
            Err(AuthError::Malformed),
            "count {count}"
        );
    }
    // Control: count 0, and count 1 with an approver, decode.
    let mut zero = stem.to_vec();
    zero.extend_from_slice(&0u32.to_be_bytes());
    assert!(Delegation::from_bytes(&envelope(0x01, &signer, &zero, &sig)).is_ok());
    let mut one = stem.to_vec();
    one.extend_from_slice(&1u32.to_be_bytes());
    lp(&mut one, &key());
    assert!(Delegation::from_bytes(&envelope(0x01, &signer, &one, &sig)).is_ok());
}

#[test]
fn an_approver_that_is_not_a_key_length_is_refused() {
    let (signer, base, sig) = minimal_parts();
    let stem = &base[..base.len() - 4];
    for len in [0usize, 1, 1_951, 1_953, 2_016, 2_018, 65] {
        let mut body = stem.to_vec();
        body.extend_from_slice(&1u32.to_be_bytes());
        lp(&mut body, &vec![9u8; len]);
        assert_eq!(
            Delegation::from_bytes(&envelope(0x01, &signer, &body, &sig)),
            Err(AuthError::Malformed),
            "len {len}"
        );
    }
    // Controls: both key lengths pass.
    for len in [1_952usize, 2_017] {
        let mut body = stem.to_vec();
        body.extend_from_slice(&1u32.to_be_bytes());
        lp(&mut body, &vec![9u8; len]);
        assert!(
            Delegation::from_bytes(&envelope(0x01, &signer, &body, &sig)).is_ok(),
            "len {len}"
        );
    }
}

#[test]
fn a_delegate_key_that_is_not_a_key_length_is_refused() {
    let (signer, base, sig) = minimal_parts();
    // `base` starts with LP(delegate_key).
    let old_len = u32::from_be_bytes(base[..4].try_into().unwrap()) as usize;
    let rest = &base[4 + old_len..];
    for len in [0usize, 65, 1_951, 1_953] {
        let mut body = Vec::new();
        lp(&mut body, &vec![9u8; len]);
        body.extend_from_slice(rest);
        assert_eq!(
            Delegation::from_bytes(&envelope(0x01, &signer, &body, &sig)),
            Err(AuthError::Malformed),
            "len {len}"
        );
    }
    let mut body = Vec::new();
    lp(&mut body, &vec![9u8; 2_017]);
    body.extend_from_slice(rest);
    assert!(Delegation::from_bytes(&envelope(0x01, &signer, &body, &sig)).is_ok());
}

#[test]
fn approver_bytes_with_a_defect_are_refused() {
    let good = sample("delegation_three_approvers");

    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(Delegation::from_bytes(&trailing), Err(AuthError::Malformed));

    // Bytes left inside the signed block after the last approver.
    let at = offset_of_signed(&good);
    let signed_len = u32::from_be_bytes(good[at - 4..at].try_into().unwrap()) as usize;
    let signer = &good[7..at - 4];
    let sig = &good[at + signed_len + 4..];
    let mut body = good[at + 1..at + signed_len].to_vec();
    body.push(0);
    assert_eq!(
        Delegation::from_bytes(&envelope(0x01, signer, &body, sig)),
        Err(AuthError::Malformed)
    );
    // Control: without the extra byte it is the original and decodes.
    body.pop();
    assert_eq!(envelope(0x01, signer, &body, sig), good);
    assert!(Delegation::from_bytes(&good).is_ok());

    for n in (0..good.len()).step_by(61).chain([good.len() - 1]) {
        assert_eq!(
            Delegation::from_bytes(&good[..n]),
            Err(AuthError::Malformed),
            "cut at {n}"
        );
    }
}

#[test]
fn an_approval_signed_by_an_approver_is_the_same_wire_form() {
    let b = sample("approval_by_named_approver");
    assert_eq!(&b[..2], &[0x03, 0x03]);
    let a = Approval::from_bytes(&b).unwrap();
    // The signer block is the approver's key.
    assert_eq!(&b[7..7 + a.approver_key.len()], &a.approver_key[..]);
    assert_eq!(a.to_bytes(), b);
}

// ---- the algorithm byte -----------------------------------------------------------

/// The header `alg` and the signed block's first byte must agree, and the
/// signer key must be the length the algorithm implies.
#[test]
fn the_alg_byte_must_agree_between_header_and_signed_block() {
    let (signer, base, sig) = minimal_parts();
    // Control: both 0x01 with a 1,952-byte key.
    assert!(
        Delegation::from_bytes(&envelope_with(0x01, 0x03, 0x01, &signer, 0x01, &base, &sig))
            .is_ok()
    );
    // Header 0x01, signed 0x02: refused. Header 0x02, signed 0x01: refused.
    assert_eq!(
        Delegation::from_bytes(&envelope_with(0x01, 0x03, 0x01, &signer, 0x02, &base, &sig)),
        Err(AuthError::Malformed)
    );
    assert_eq!(
        Delegation::from_bytes(&envelope_with(0x01, 0x03, 0x02, &signer, 0x01, &base, &sig)),
        Err(AuthError::Malformed)
    );
    // Both 0x02 on a pure-length key: the key is the wrong length for it.
    assert_eq!(
        Delegation::from_bytes(&envelope_with(0x01, 0x03, 0x02, &signer, 0x02, &base, &sig)),
        Err(AuthError::Malformed)
    );
}

#[test]
fn an_unknown_alg_byte_is_refused_as_an_algorithm() {
    let (signer, base, sig) = minimal_parts();
    for alg in [0x00u8, 0x03, 0xFF] {
        let b = envelope_with(0x01, 0x03, alg, &signer, alg, &base, &sig);
        assert_eq!(
            Delegation::from_bytes(&b),
            Err(AuthError::AlgorithmNotAccepted),
            "alg {alg:#x}"
        );
    }
}
