//! Regressions found while merging the 0.5.0 work: nonce replay across compaction,
//! a lock left by a dead process, and a forbidden key presented in its other form.

use aethel_auth::{AuthError, Bounds, FileJournalNonceStore, Holder, NonceStore, TrustDirectory};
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

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("aethel-probe-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn probe_replica_refuses_a_replay_after_another_replica_compacts() {
    let path = dir("compact").join("nonces");
    let a = FileJournalNonceStore::open(&path, NOW).unwrap();
    let b = FileJournalNonceStore::open(&path, NOW).unwrap();

    // Five short-lived nonces through B, then one claim through A so A has read them all.
    for i in 0..5u8 {
        assert!(block_on(b.claim(&[i; 32], NOW + 1)).unwrap());
    }
    assert!(block_on(a.claim(&[5; 32], NOW + 1)).unwrap());
    assert!(
        !block_on(a.claim(&[0; 32], NOW + 1)).unwrap(),
        "control: A sees B's claims"
    );

    // B compacts the expired entries away, then records new live nonces.
    b.compact(NOW + 10).unwrap();
    for i in 100..108u8 {
        assert!(block_on(b.claim(&[i; 32], NOW + 1000)).unwrap());
    }

    // A is asked to accept a nonce B already spent.
    assert!(
        !block_on(a.claim(&[100; 32], NOW + 1000)).unwrap(),
        "REPLAY ACCEPTED: replica A took a nonce replica B had already claimed"
    );
}

#[test]
fn probe_store_recovers_from_a_lock_left_by_a_crashed_process() {
    let path = dir("lock").join("nonces");
    FileJournalNonceStore::open(&path, NOW).expect("control: opens with no lock file");
    // What a process killed while holding the lock leaves behind.
    std::fs::write(path.with_file_name("nonces.lock"), 0u32.to_le_bytes()).unwrap();
    FileJournalNonceStore::open(&path, NOW).expect("a dead holder's lock must not be permanent");
}

#[test]
fn probe_a_forbidden_key_is_forbidden_in_its_hybrid_form_too() {
    let principal = Identity::generate(&[1; 32]).unwrap();
    let validator = Identity::generate(&[2; 32]).unwrap();
    // The 2,017-byte form: the same ML-DSA key, then a P-256 point. The
    // directory refuses it before reading the point.
    let validator_hybrid = [validator.public_key(), vec![4; 65]].concat();

    let mut trust = TrustDirectory::new();
    trust.enroll_principal(principal.public_key()).unwrap();
    trust
        .forbid_external_domain_key(validator.public_key())
        .unwrap();

    let grant = |delegate: Vec<u8>| {
        Holder::new(&principal, AUDIENCE).delegate_to(
            delegate,
            Bounds {
                actions: vec![b"pay".to_vec()],
                max_per_invocation: Some(10),
                max_total: None,
                window_secs: None,
                approval_required_above: None,
                approvers: vec![],
            },
            NOW - 10,
            NOW + 600,
        )
    };

    assert_eq!(
        trust
            .verify_delegation(&grant(validator.public_key()), AUDIENCE, NOW, false)
            .unwrap_err(),
        AuthError::KeyRoleConflict,
        "control: the plain form is refused"
    );
    assert!(
        trust
            .verify_delegation(&grant(validator_hybrid), AUDIENCE, NOW, false)
            .is_err(),
        "BYPASS: the forbidden validator key was accepted as a delegate in its hybrid form"
    );
}
