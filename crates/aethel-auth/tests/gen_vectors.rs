//! Test-only generator for the committed fixtures in `tests/vectors/`.
//!
//! Ignored by default: the fixtures are committed, and the tests that read
//! them must never regenerate them. Run on purpose, and review the diff:
//!
//! ```text
//! cargo test -p aethel-auth --all-features --test gen_vectors -- --ignored
//! ```
//!
//! `wire_v3.json` is the 0.5 wire format: one entry per value and per
//! algorithm (pure and hybrid), from fixed seeds. The normal test
//! (`wire_binary.rs`) recomputes every entry and compares.
//!
//! `v0_3_delegations.json`, `wire_v1.json` and `wire_v2.json` were produced by
//! 0.3 and 0.4 code and record what those versions signed and wrote. They are
//! **must-refuse** fixtures now and have no generator: regenerating them from
//! 0.5 code would turn them into 0.5 vectors under an old name. Do not.

mod common;

#[test]
#[ignore = "writes tests/vectors/wire_v3.json; run on purpose"]
fn generate_wire_v3() {
    let mut entries = Vec::new();
    for kind in [common::Kind::Pure, common::Kind::Hybrid] {
        for (name, ty, v) in common::values_of(kind) {
            let mut e = serde_json::json!({
                "name": name,
                "type": ty,
                "alg": match kind {
                    common::Kind::Pure => "ML-DSA-65",
                    common::Kind::Hybrid => "ML-DSA-65-ES256",
                },
                "hex": common::hex(&v.to_bytes()),
            });
            if let Some(id) = v.delegation_id() {
                e["id_hex"] = serde_json::Value::String(common::hex(&id));
            }
            entries.push(e);
        }
    }
    let doc = serde_json::json!({
        "wire_version": 3,
        "note": "every statement type, signed ML-DSA-65 and ML-DSA-65-ES256, from fixed seeds",
        "identity_seeds": "party seed byte repeated 32 times: principal 0x11, delegate 0x22, approvers 0x55 0x66 0x77",
        "es256_keys": "scalar byte i = seed + i + 0x80 (mod 256), i in 0..32",
        "vectors": entries,
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/wire_v3.json");
    std::fs::write(
        path,
        serde_json::to_string_pretty(&doc).unwrap()
            + "
",
    )
    .unwrap();
}
