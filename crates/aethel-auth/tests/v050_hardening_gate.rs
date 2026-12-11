//! v0.5.0 Authority & Nonce Hardening Release Gate:
//! 1. Mandatory non-zero request binding for privileged login and delegated operations.
//! 2. Crash-safe atomic `FileJournalNonceStore` across concurrent replicas and process restarts.
//! 3. Automatic cached-delegation invalidation (`AuthError::TrustChanged`) on any trust mutation.
//! 4. Cryptographic domain separation preventing validator / settlement keys from acting in
//!    agent delegation roles.

use std::sync::Arc;

use aethel_auth::{
    authorise_privileged, compute_request_digest, verify_privileged_login, AuthError, Bounds,
    FileJournalNonceStore, Holder, InMemoryNonceStore, NonceStore, TrustDirectory, TrustRevision,
    VerifyParams,
};
use aethel_core::signing::Identity;

const AUDIENCE: &[u8] = b"https://authority.aethel.network";
const NOW: u64 = 1_750_000_000;

fn block_on<F: core::future::Future>(f: F) -> F::Output {
    use core::task::{Context, Poll, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut f = Box::pin(f);
    match f.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future parked unexpectedly"),
    }
}

fn identity(seed: u8) -> Identity {
    Identity::generate(&[seed; 32]).expect("32 bytes of entropy")
}

fn params() -> VerifyParams<'static> {
    VerifyParams {
        expected_audience: AUDIENCE,
        now: NOW,
        max_age_secs: 300,
        require_hybrid: false,
    }
}

#[test]
fn gate_1_privileged_operations_require_non_zero_request_binding() {
    let principal = identity(0x11);
    let agent = identity(0x22);
    let principal_holder = Holder::new(&principal, AUDIENCE);
    let agent_holder = Holder::new(&agent, AUDIENCE);

    let delegation = principal_holder.delegate_to(
        agent.public_key(),
        Bounds {
            actions: vec![b"governance/rotate".to_vec()],
            max_per_invocation: Some(1),
            ..Default::default()
        },
        NOW - 60,
        NOW + 3600,
    );

    let req_digest_a = compute_request_digest(
        b"POST",
        b"/v1/governance/rotate",
        br#"{"validator":"val-01"}"#,
        Some(b"chan-binding-a"),
    );
    let req_digest_b = compute_request_digest(
        b"POST",
        b"/v1/governance/rotate",
        br#"{"validator":"val-02"}"#,
        Some(b"chan-binding-a"),
    );

    // 1. Unbound login proof is rejected with RequestBindingRequired before touching nonces.
    let unbound = agent_holder.login([0x31u8; 32], NOW - 5, 60);
    let nonces = InMemoryNonceStore::new();
    assert_eq!(
        block_on(verify_privileged_login(
            &unbound,
            params(),
            &req_digest_a,
            &[] as &[Vec<u8>],
            &nonces,
        ))
        .unwrap_err(),
        AuthError::RequestBindingRequired
    );
    assert!(
        nonces.is_empty(),
        "rejected unbound proof must spend no nonce"
    );

    // 2. All-zero server request digest is rejected with RequestBindingRequired.
    let bound_zero = agent_holder.login_for_request([0x32u8; 32], NOW - 5, 60, [0u8; 32]);
    assert_eq!(
        block_on(verify_privileged_login(
            &bound_zero,
            params(),
            &[0u8; 32],
            &[] as &[Vec<u8>],
            &nonces,
        ))
        .unwrap_err(),
        AuthError::RequestBindingRequired
    );

    // 3. Request-bound proof verifies for req_digest_a, and authorise_privileged rejects req_digest_b.
    let bound_a = agent_holder.login_for_request([0x33u8; 32], NOW - 5, 60, req_digest_a);
    let caller = block_on(verify_privileged_login(
        &bound_a,
        params(),
        &req_digest_a,
        &[] as &[Vec<u8>],
        &nonces,
    ))
    .expect("privileged request-bound login succeeds");

    let principals = vec![principal.public_key()];
    assert_eq!(
        authorise_privileged(
            &delegation,
            &caller,
            AUDIENCE,
            &req_digest_b,
            &principals,
            &[] as &[Vec<u8>],
            &[] as &[[u8; 32]],
            b"governance/rotate",
            Some(1),
            NOW,
            false,
        )
        .unwrap_err(),
        AuthError::RequestMismatch,
        "transplanting a verified RequestBoundIdentity onto another request must fail"
    );

    let obligations = authorise_privileged(
        &delegation,
        &caller,
        AUDIENCE,
        &req_digest_a,
        &principals,
        &[] as &[Vec<u8>],
        &[] as &[[u8; 32]],
        b"governance/rotate",
        Some(1),
        NOW,
        false,
    )
    .expect("matching request digest authorises");
    assert!(obligations.is_clear());
}

#[test]
fn gate_2_file_journal_nonce_store_is_atomic_across_replicas_restarts_and_torn_tails() {
    let dir = std::env::temp_dir().join(format!(
        "aethel_auth_nonce_gate_{}_{}",
        std::process::id(),
        NOW
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let journal_path = dir.join("nonces.journal");

    // Two independent replica handles sharing the same on-disk journal path.
    let replica_1 = Arc::new(FileJournalNonceStore::open(&journal_path, NOW).unwrap());
    let replica_2 = Arc::new(FileJournalNonceStore::open(&journal_path, NOW).unwrap());

    let contested_nonce = [0xAAu8; 32];
    let mut handles = Vec::new();
    for idx in 0..8usize {
        let store = if idx % 2 == 0 {
            Arc::clone(&replica_1)
        } else {
            Arc::clone(&replica_2)
        };
        handles.push(std::thread::spawn(move || {
            block_on(store.claim(&contested_nonce, NOW + 600)).unwrap()
        }));
    }

    let wins: usize = handles
        .into_iter()
        .map(|h| usize::from(h.join().expect("worker panicked")))
        .sum();
    assert_eq!(
        wins, 1,
        "exactly one concurrent replica thread may claim a contested nonce"
    );

    // Claim an expiring nonce and a long-lived nonce, then drop both replicas (simulated restart).
    let expiring_nonce = [0xBBu8; 32];
    let surviving_nonce = [0xCCu8; 32];
    assert!(block_on(replica_1.claim(&expiring_nonce, NOW + 30)).unwrap());
    assert!(block_on(replica_2.claim(&surviving_nonce, NOW + 900)).unwrap());
    drop(replica_1);
    drop(replica_2);

    // Append 11 garbage bytes to simulate a torn record from power loss mid-append.
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7])
            .unwrap();
    }

    // Restart after NOW + 60: torn tail repaired, expiring_nonce evicted, surviving & contested nonces retained!
    let restarted = FileJournalNonceStore::open(&journal_path, NOW + 60).unwrap();
    assert!(
        !block_on(restarted.claim(&contested_nonce, NOW + 600)).unwrap(),
        "contested nonce must remain spent across restart"
    );
    assert!(
        !block_on(restarted.claim(&surviving_nonce, NOW + 900)).unwrap(),
        "surviving nonce must remain spent across restart"
    );
    assert!(
        block_on(restarted.claim(&expiring_nonce, NOW + 900)).unwrap(),
        "expired nonce may be reclaimed after retention window passes"
    );

    let active_after_compact = restarted.compact(NOW + 60).unwrap();
    assert_eq!(active_after_compact, 3);
    drop(restarted);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gate_3_cached_delegation_invalidates_immediately_on_trust_changes_and_role_conflicts() {
    let principal_a = identity(0x41);
    let principal_b = identity(0x42);
    let agent = identity(0x43);
    let validator_consensus_key = identity(0x99);

    let mut trust = TrustDirectory::new();
    assert_eq!(trust.revision(), TrustRevision::INITIAL);

    // Registering a validator consensus key forbids it from delegation domains.
    trust
        .forbid_external_domain_key(validator_consensus_key.public_key())
        .unwrap();
    assert_eq!(
        trust
            .enroll_principal(validator_consensus_key.public_key())
            .unwrap_err(),
        AuthError::KeyRoleConflict,
        "validator key must never be enrolled as an agent delegation principal"
    );

    trust.enroll_principal(principal_a.public_key()).unwrap();
    trust.enroll_principal(principal_b.public_key()).unwrap();

    // Validator key cannot be a delegate either.
    let bad_delegation = Holder::new(&principal_a, AUDIENCE).delegate_to(
        validator_consensus_key.public_key(),
        Bounds {
            actions: vec![b"trade".to_vec()],
            ..Default::default()
        },
        NOW - 10,
        NOW + 600,
    );
    assert_eq!(
        trust
            .verify_delegation(&bad_delegation, AUDIENCE, NOW, false)
            .unwrap_err(),
        AuthError::KeyRoleConflict
    );

    let good_delegation = Holder::new(&principal_a, AUDIENCE).delegate_to(
        agent.public_key(),
        Bounds {
            actions: vec![b"trade".to_vec()],
            ..Default::default()
        },
        NOW - 10,
        NOW + 600,
    );

    let cached = trust
        .verify_delegation(&good_delegation, AUDIENCE, NOW, false)
        .expect("valid delegation verified at current trust revision");
    assert!(trust
        .authorise_cached(&cached, AUDIENCE, &agent.public_key(), b"trade", None, NOW)
        .is_ok());

    // Mutate trust state (remove an unrelated principal_b -> bumps TrustRevision).
    // Even though principal_a is still enrolled, the cached decision MUST invalidate until re-verified!
    let prev_rev = trust.revision();
    let new_rev = trust.remove_principal(&principal_b.public_key());
    assert!(new_rev > prev_rev);
    assert_eq!(
        trust
            .authorise_cached(&cached, AUDIENCE, &agent.public_key(), b"trade", None, NOW)
            .unwrap_err(),
        AuthError::TrustChanged,
        "any trust mutation must invalidate cached delegation handles"
    );

    // Re-verifying under new_rev succeeds for principal_a, then removing principal_a fails closed.
    let refreshed = trust
        .verify_delegation(&good_delegation, AUDIENCE, NOW, false)
        .expect("re-verification under new trust revision succeeds");
    trust.remove_principal(&principal_a.public_key());
    assert_eq!(
        trust
            .authorise_cached(
                &refreshed,
                AUDIENCE,
                &agent.public_key(),
                b"trade",
                None,
                NOW
            )
            .unwrap_err(),
        AuthError::TrustChanged
    );
    assert_eq!(
        trust
            .verify_delegation(&good_delegation, AUDIENCE, NOW, false)
            .unwrap_err(),
        AuthError::NotAuthorised
    );
}
