//! Proofs made before the request digest existed are refused by 0.5.
//!
//! The fixture was written by the crate at `f43ef88`, the last commit before
//! `LoginProof::request_digest`, with a fixed identity. It stays as a
//! **must-refuse** fixture: in 0.5 a proof names its signature algorithm and
//! signs it, so a proof made then has no `alg`, and its signature covers bytes
//! that no longer start with the algorithm byte. If these start passing, a
//! verifier is accepting a statement that never named the algorithm it was
//! signed with.
//!
//! Each refusal has its control: a 0.5 proof of the same shape, signed the
//! same way (pure ML-DSA-65), passes under the same parameters.

use aethel_auth::{
    verify_login, Algorithm, AuthError, Holder, InMemoryNonceStore, LoginProof, VerifyParams,
};
use aethel_core::signing::Identity;

const FIXTURE: &str = include_str!("fixtures/login_proofs_f43ef88.json");
const AUDIENCE: &[u8] = b"https://verify.example.com";

/// Minimal executor. None of these futures yield, so polling once is enough.
fn block_on<F: core::future::Future>(f: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut f = Box::pin(f);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future parked; this store does not yield"),
    }
}

fn params() -> VerifyParams<'static> {
    VerifyParams {
        require_hybrid: false,
        expected_audience: AUDIENCE,
        now: 1_700_000_010,
        max_age_secs: 300,
    }
}

fn verify(proof: &LoginProof) -> Result<(), AuthError> {
    block_on(verify_login(
        proof,
        params(),
        &[] as &[Vec<u8>],
        &InMemoryNonceStore::new(),
    ))
    .map(|_| ())
}

/// A 0.5 proof of the same shape as the fixture's: this audience, the same
/// window, signed pure.
fn current_twin() -> LoginProof {
    let id = Identity::generate(&[3u8; 32]).unwrap();
    Holder::new(&id, AUDIENCE).login([8u8; 32], 1_700_000_000, 60)
}

/// Control for everything below: a current proof verifies under these
/// parameters, so a refusal of the old ones is about them.
#[test]
fn control_a_current_pure_proof_verifies_here() {
    assert_eq!(current_twin().alg, Algorithm::MlDsa65);
    verify(&current_twin()).expect("the 0.5 twin verifies");
}

#[test]
fn proofs_made_at_f43ef88_do_not_decode() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    assert_eq!(fixture["made_at"], "f43ef88");
    for name in ["plain", "with_commitment"] {
        assert!(
            serde_json::from_value::<LoginProof>(fixture[name].clone()).is_err(),
            "{name}: an old proof decoded with no alg"
        );
    }
    // Control: the 0.5 twin round-trips through JSON.
    let twin = current_twin();
    let json = serde_json::to_value(&twin).unwrap();
    assert_eq!(json["alg"], "ML-DSA-65");
    assert_eq!(serde_json::from_value::<LoginProof>(json).unwrap(), twin);
}

/// Even with the algorithm added by hand, an old proof's signature was made
/// over bytes that do not start with the algorithm byte, so it does not
/// verify.
#[test]
fn proofs_made_at_f43ef88_do_not_verify_even_given_an_alg() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    for name in ["plain", "with_commitment"] {
        let mut json = fixture[name].clone();
        json["alg"] = serde_json::Value::String("ML-DSA-65".into());
        let proof: LoginProof = serde_json::from_value(json).unwrap();
        assert_eq!(verify(&proof), Err(AuthError::BadSignature), "{name}");
    }
}
