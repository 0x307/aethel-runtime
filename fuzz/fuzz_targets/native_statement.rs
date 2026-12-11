#![no_main]
//! The native binary decoders (`from_bytes` of the four statements of wire v3)
//! on arbitrary bytes. It must not panic, and the encoding is canonical: any
//! input a decoder accepts must be reproduced exactly by `to_bytes`. The type
//! tag is the first byte, so at most one decoder can accept an input.
//!
//! Input is `mode(1) ‖ rest`: mode 0 decodes `rest` as given; mode 1..=4
//! decodes `rest` with its tag byte forced to that statement's, so the fuzzer
//! reaches each body without having to find the tag first.

use aethel_auth::{Approval, Delegation, DelegationRevocation, LoginProof};
use libfuzzer_sys::fuzz_target;

fn check(bytes: &[u8]) -> usize {
    let mut accepted = 0;
    if let Ok(v) = Delegation::from_bytes(bytes) {
        assert_eq!(v.to_bytes(), bytes, "Delegation does not re-encode identically");
        accepted += 1;
    }
    if let Ok(v) = LoginProof::from_bytes(bytes) {
        assert_eq!(v.to_bytes(), bytes, "LoginProof does not re-encode identically");
        accepted += 1;
    }
    if let Ok(v) = Approval::from_bytes(bytes) {
        assert_eq!(v.to_bytes(), bytes, "Approval does not re-encode identically");
        accepted += 1;
    }
    if let Ok(v) = DelegationRevocation::from_bytes(bytes) {
        assert_eq!(v.to_bytes(), bytes, "DelegationRevocation does not re-encode identically");
        accepted += 1;
    }
    accepted
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut bytes = rest.to_vec();
    match mode % 5 {
        0 => {}
        tag => {
            if let Some(first) = bytes.first_mut() {
                *first = tag;
            }
        }
    }
    assert!(check(&bytes) <= 1, "two decoders accepted one input");
});
