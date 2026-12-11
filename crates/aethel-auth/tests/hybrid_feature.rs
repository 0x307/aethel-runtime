//! The `hybrid` feature, checked against a real hybrid delegation from the
//! committed vectors: with the feature it verifies, without it it is refused.
//! One input, two builds, so each result is the other's control.

use aethel_auth::{verify_delegation, Algorithm, AuthError, Delegation};

fn vector(alg: Algorithm) -> Delegation {
    let file: serde_json::Value =
        serde_json::from_str(include_str!("vectors/wire_v3.json")).expect("vectors parse");
    let hex = file["vectors"]
        .as_array()
        .expect("a list")
        .iter()
        .find(|v| v["name"] == "delegation_minimal" && v["alg"] == alg.name())
        .and_then(|v| v["hex"].as_str())
        .expect("a delegation signed with that algorithm");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    Delegation::from_bytes(&bytes).expect("decodes in every build")
}

fn verify(alg: Algorithm, require_hybrid: bool) -> Result<(), AuthError> {
    let d = vector(alg);
    verify_delegation(&d, &d.audience, d.not_before, require_hybrid)
}

#[test]
fn a_pure_delegation_verifies_in_every_build() {
    assert_eq!(verify(Algorithm::MlDsa65, false), Ok(()));
    assert_eq!(
        verify(Algorithm::MlDsa65, true),
        Err(AuthError::AlgorithmNotAccepted)
    );
}

#[cfg(feature = "hybrid")]
#[test]
fn a_hybrid_delegation_verifies_with_the_feature() {
    assert_eq!(verify(Algorithm::MlDsa65Es256, false), Ok(()));
    assert_eq!(verify(Algorithm::MlDsa65Es256, true), Ok(()));
}

#[cfg(not(feature = "hybrid"))]
#[test]
fn a_hybrid_delegation_is_refused_without_the_feature() {
    for require_hybrid in [false, true] {
        assert_eq!(
            verify(Algorithm::MlDsa65Es256, require_hybrid),
            Err(AuthError::AlgorithmNotAccepted)
        );
    }
}
