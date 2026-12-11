#![no_main]
//! `authorise` on an arbitrary delegation and an arbitrary request, against
//! the fixed owner as the one recognised principal and empty revocation lists.
//! Input is `flags(1) ‖ now_delta(i32 LE) ‖ amount(16 LE) ‖ action chunk ‖
//! rest`:
//!
//! * flags bit 0: the amount is given (else `None`). Bit 1: `require_hybrid`.
//!   Bit 2: the delegate key is the fixed agent's (else the first chunk of
//!   `rest` is the key). Bit 3: `rest` (after any key chunk) is 3-byte edits
//!   applied to the fixed delegation's bytes (else it is the delegation's
//!   bytes, decoded by `Delegation::from_bytes`).
//! * `now` is the fixed not-before plus the signed delta.
//!
//! It must not panic. An `Ok` must be for the fixed delegation byte for byte,
//! by the fixed agent, for an action it lists, with an amount within its
//! per-invocation ceiling, inside its validity window.

use aethel_auth::{authorise, Delegation};
use aethel_runtime_fuzz::{
    apply_edits, bounds, cast, delegation, delegation_bytes, take_chunk, AMOUNT, AUDIENCE, EXPIRES,
    NOT_BEFORE,
};
use libfuzzer_sys::fuzz_target;
use std::sync::Once;

const NO_KEYS: &[Vec<u8>] = &[];
const NO_IDS: &[[u8; 32]] = &[];

fn run(d: &Delegation, delegate_key: &[u8], action: &[u8], amount: Option<u128>, now: u64, hybrid: bool) -> bool {
    authorise(
        d,
        AUDIENCE,
        &[cast().owner_key.clone()],
        NO_KEYS,
        NO_IDS,
        delegate_key,
        action,
        amount,
        now,
        hybrid,
    )
    .is_ok()
}

static CONTROL: Once = Once::new();

fuzz_target!(|data: &[u8]| {
    CONTROL.call_once(|| {
        let c = cast();
        assert!(
            run(delegation(), &c.agent_key, b"pay", Some(AMOUNT), NOT_BEFORE + 1, true),
            "the fixed delegation must authorise the fixed request"
        );
    });
    if data.len() < 21 {
        return;
    }
    let flags = data[0];
    let delta = i32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let mut amt = [0u8; 16];
    amt.copy_from_slice(&data[5..21]);
    let mut rest = &data[21..];
    let action = take_chunk(&mut rest).to_vec();
    let now = (NOT_BEFORE as i64 + i64::from(delta)).max(0) as u64;
    let amount = (flags & 1 != 0).then(|| u128::from_le_bytes(amt));
    let hybrid = flags & 2 != 0;
    let delegate_key: Vec<u8> = if flags & 4 != 0 {
        cast().agent_key.clone()
    } else {
        take_chunk(&mut rest).to_vec()
    };
    let bytes: Vec<u8> = if flags & 8 != 0 {
        apply_edits(delegation_bytes(), rest)
    } else {
        rest.to_vec()
    };
    let Ok(d) = Delegation::from_bytes(&bytes) else {
        return;
    };
    if run(&d, &delegate_key, &action, amount, now, hybrid) {
        let fixed = bounds();
        assert_eq!(d.to_bytes(), delegation_bytes(), "authorised a delegation nobody signed");
        assert_eq!(delegate_key, cast().agent_key, "authorised the wrong delegate");
        assert!(fixed.actions.contains(&action), "authorised an action the grant does not list");
        match amount {
            Some(a) => assert!(Some(a) <= fixed.max_per_invocation, "authorised an amount over the ceiling"),
            None => panic!("authorised a request with no amount under a bounded grant"),
        }
        assert!((NOT_BEFORE..EXPIRES).contains(&now), "authorised outside the validity window");
    }
});
