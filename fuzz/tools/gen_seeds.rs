//! Writes the seed corpus under `fuzz/seeds/<target>/`, deterministically, from
//! the same fixtures the targets use. Run from the `fuzz` directory:
//! `cargo run --bin gen_seeds`.

use std::fs;
use std::path::Path;

use aethel_runtime_fuzz::*;

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("seeds").join(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), bytes).unwrap();
}

fn with_mode(mode: u8, rest: &[u8]) -> Vec<u8> {
    let mut v = vec![mode];
    v.extend_from_slice(rest);
    v
}

fn main() {
    // authorise
    let dl = delegation_bytes();
    let mk = |flags: u8, delta: i32, amount: u128, action: &[u8], key: Option<&[u8]>, tail: &[u8]| {
        let mut v = vec![flags];
        v.extend_from_slice(&delta.to_le_bytes());
        v.extend_from_slice(&amount.to_le_bytes());
        put_chunk(&mut v, action);
        if let Some(k) = key {
            put_chunk(&mut v, k);
        }
        v.extend_from_slice(tail);
        v
    };
    // bit0 amount, bit1 hybrid, bit2 fixed agent key, bit3 edits.
    write("authorise", "honest", &mk(0b0111, 10, 50, b"pay", None, dl));
    write("authorise", "honest-via-edits", &mk(0b1111, 10, 50, b"pay", None, &[]));
    write("authorise", "no-amount", &mk(0b0110, 10, 0, b"pay", None, dl));
    write("authorise", "over-ceiling", &mk(0b0111, 10, 10_001, b"pay", None, dl));
    write("authorise", "expired", &mk(0b0111, 3_601, 50, b"pay", None, dl));
    write("authorise", "other-action", &mk(0b0111, 10, 50, b"burn", None, dl));
    write("authorise", "chunk-key", &mk(0b0011, 10, 50, b"pay", Some(&cast().agent_key), dl));
    write("authorise", "garbage-delegation", &mk(0b0111, 10, 50, b"pay", None, &dl[..dl.len() / 3]));

    // native_statement
    write("native_statement", "delegation", &with_mode(0, dl));
    write("native_statement", "login", &with_mode(0, &login_bytes()));
    write("native_statement", "approval", &with_mode(0, &approval_bytes()));
    write("native_statement", "revocation", &with_mode(0, &revocation_bytes()));
    write("native_statement", "delegation-wrong-tag", &with_mode(2, dl));
    write("native_statement", "header-only", &with_mode(0, &dl[..3]));
    write("native_statement", "trailing-byte", &with_mode(0, &[dl, &[0u8]].concat()));
}
