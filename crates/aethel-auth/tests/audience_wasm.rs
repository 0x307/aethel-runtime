//! The audience vectors under `wasm32-unknown-unknown`.
//!
//! Run with
//! `wasm-pack test --node -- --features audience --test audience_wasm`, from
//! `crates/aethel-auth`.
//! The same file and the same runner as `tests/audience.rs`, so a vector that
//! passes natively and fails here (or the reverse) is a real difference
//! between the two builds. On a native target this file compiles to nothing.
#![cfg(target_arch = "wasm32")]

mod audience_support;

use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn every_vector_gives_the_same_result_as_native() {
    let ran = audience_support::run_vectors();
    assert!(ran >= 60, "only {ran} vectors ran");
}

#[wasm_bindgen_test]
fn a_few_by_hand_so_a_broken_runner_cannot_pass() {
    use aethel_auth::audience::{canonicalize, AudienceError};

    assert_eq!(
        canonicalize("https://API.Example.com:443/")
            .unwrap()
            .as_str(),
        "https://api.example.com"
    );
    assert_eq!(
        canonicalize("https://bücher.example").unwrap().as_str(),
        "https://xn--bcher-kva.example"
    );
    assert_eq!(
        canonicalize("https://api.example.com/a/../payments"),
        Err(AudienceError::PathDotSegment)
    );
}
