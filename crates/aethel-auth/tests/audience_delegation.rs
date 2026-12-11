//! Delegation checking stays byte for byte against a canonical audience.
//!
//! The canonical form is made where an audience is created. The check is not
//! changed to match: a delegation for one path is not valid at a longer path,
//! at a prefix, or at another spelling of the same path. Needs the `audience`
//! and `holder` features.

use aethel_auth::audience::canonicalize;
use aethel_auth::{verify_delegation, AuthError, Bounds, Holder, VerifiedDelegation};
use aethel_core::signing::Identity;

const NOW: u64 = 1_700_000_000;

fn identity(seed: u8) -> Identity {
    Identity::generate(&[seed; 32]).expect("32 bytes of entropy")
}

/// The canonical bytes of an audience, as a delegation carries them.
fn audience(text: &str) -> Vec<u8> {
    canonicalize(text)
        .expect("canonical audience")
        .as_bytes()
        .to_vec()
}

/// A delegation for `https://api.example.com/payments`.
fn payments_delegation() -> aethel_auth::Delegation {
    let principal_id = identity(201);
    let agent_id = identity(202);
    let holder =
        Holder::new(&principal_id, audience("https://api.example.com/payments"));
    holder.delegate_to(
        agent_id.public_key(),
        Bounds {
            actions: vec![b"transfer".to_vec()],
            ..Bounds::default()
        },
        NOW - 10,
        NOW + 3600,
    )
}

#[test]
fn a_delegation_for_payments_passes_at_payments() {
    // The positive control: without it, every refusal below could be a
    // delegation that is simply broken.
    let delegation = payments_delegation();
    verify_delegation(
        &delegation,
        &audience("https://api.example.com/payments"),
        NOW,
        false,
    )
    .expect("same canonical audience");
}

#[test]
fn a_delegation_for_payments_is_refused_at_a_longer_path() {
    let delegation = payments_delegation();
    assert_eq!(
        verify_delegation(
            &delegation,
            &audience("https://api.example.com/payments/refunds"),
            NOW,
            false
        ),
        Err(AuthError::AudienceMismatch)
    );
}

#[test]
fn a_delegation_for_payments_is_refused_at_a_prefix_of_its_path() {
    let delegation = payments_delegation();
    assert_eq!(
        verify_delegation(
            &delegation,
            &audience("https://api.example.com/pay"),
            NOW,
            false
        ),
        Err(AuthError::AudienceMismatch)
    );
}

#[test]
fn a_delegation_for_payments_is_refused_at_the_bare_origin_and_other_cases() {
    let delegation = payments_delegation();
    for other in [
        "https://api.example.com",
        "https://api.example.com/Payments",
        "https://api.example.com:8443/payments",
        "https://other.example.com/payments",
    ] {
        assert_eq!(
            verify_delegation(&delegation, &audience(other), NOW, false),
            Err(AuthError::AudienceMismatch),
            "{other}"
        );
    }
}

/// The check does no normalising. A spelling that canonicalises to the right
/// audience still fails when it is passed in raw, which is why the canonical
/// form has to be made where an audience is created.
#[test]
fn the_check_does_not_normalise_a_non_canonical_spelling() {
    let delegation = payments_delegation();
    for raw in [
        "https://api.example.com/payments/",
        "https://API.example.com/payments",
        "https://api.example.com:443/payments",
        "https://api.example.com/%70ayments",
    ] {
        assert_eq!(
            verify_delegation(&delegation, raw.as_bytes(), NOW, false),
            Err(AuthError::AudienceMismatch),
            "{raw}"
        );
        // And the same spelling, fixed first, does match.
        verify_delegation(&delegation, &audience(raw), NOW, false).expect(raw);
    }
}

#[test]
fn a_verified_delegation_recheck_is_byte_for_byte_too() {
    let delegation = payments_delegation();
    let principals = vec![delegation.principal_key.clone()];
    let no_keys: &[Vec<u8>] = &[];
    let no_ids: &[[u8; 32]] = &[];
    let verified = VerifiedDelegation::verify(
        &delegation,
        &audience("https://api.example.com/payments"),
        &principals,
        no_keys,
        no_ids,
        NOW,
        false,
    )
    .expect("verifies at its own audience");

    verified
        .recheck(
            &audience("https://api.example.com/payments"),
            no_keys,
            no_ids,
            NOW,
        )
        .expect("rechecks at its own audience");
    assert_eq!(
        verified.recheck(
            &audience("https://api.example.com/payments/refunds"),
            no_keys,
            no_ids,
            NOW
        ),
        Err(AuthError::AudienceMismatch)
    );
    assert_eq!(
        verified.recheck(
            &audience("https://api.example.com/pay"),
            no_keys,
            no_ids,
            NOW
        ),
        Err(AuthError::AudienceMismatch)
    );
}
