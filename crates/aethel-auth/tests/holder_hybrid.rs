//! `Holder::new` signs `ML-DSA-65-ES256`; `Holder::new` signs
//! pure `ML-DSA-65`. Both verify, and the public key is the form it signs
//! with. The full matrix of statements, refusals and controls is in
//! `hybrid.rs`.

use aethel_auth::{
    authorise, Algorithm, Bounds, Holder, ES256_COMPOSITE_KEY_LEN, ML_DSA_65_KEY_LEN,
};
use aethel_core::signing::Identity;

const AUDIENCE: &[u8] = b"https://pay.example.com";
const NOW: u64 = 1_800_000_000;

fn identity(seed: u8) -> Identity {
    Identity::generate(&[seed; 32]).expect("32 bytes of entropy")
}

fn es256(seed: u8) -> p256::SecretKey {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    p256::SecretKey::from_slice(&d).expect("a scalar in range")
}

#[test]
fn a_hybrid_holder_has_the_2017_byte_key_and_a_pure_one_the_1952_byte_key() {
    let (id, k) = (identity(1), es256(0x40));
    let hybrid = Holder::new_hybrid(&id, &k, AUDIENCE);
    let pure = Holder::new(&id, AUDIENCE);
    assert_eq!(hybrid.algorithm(), Algorithm::MlDsa65Es256);
    assert_eq!(pure.algorithm(), Algorithm::MlDsa65);
    assert_eq!(hybrid.public_key().len(), ES256_COMPOSITE_KEY_LEN);
    assert_eq!(pure.public_key().len(), ML_DSA_65_KEY_LEN);
    // The ML-DSA half of the hybrid key is the pure key.
    assert_eq!(
        hybrid.public_key()[..ML_DSA_65_KEY_LEN],
        pure.public_key()[..]
    );
}

#[test]
fn a_hybrid_delegation_authorises_and_so_does_a_pure_one() {
    let (principal, delegate, k) = (identity(1), identity(2), es256(0x40));
    for holder in [
        Holder::new_hybrid(&principal, &k, AUDIENCE),
        Holder::new(&principal, AUDIENCE),
    ] {
        let d = holder.delegate_to(
            delegate.public_key(),
            Bounds {
                actions: vec![b"pay".to_vec()],
                ..Bounds::default()
            },
            NOW - 10,
            NOW + 3600,
        );
        assert_eq!(d.alg, holder.algorithm());
        let _ = authorise(
            &d,
            AUDIENCE,
            &[holder.public_key()],
            &[] as &[Vec<u8>],
            &[] as &[[u8; 32]],
            &delegate.public_key(),
            b"pay",
            None,
            NOW,
            false,
        )
        .expect("verifies");
    }
}
