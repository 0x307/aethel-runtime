//! The shared audience vectors, run by `tests/audience.rs` natively and by
//! `tests/audience_wasm.rs` under `wasm-bindgen-test`. One file of cases, one
//! runner, so the two builds cannot disagree without a test failing.

use aethel_auth::audience::{canonicalize, is_canonical};

const VECTORS: &str = include_str!("../vectors/audience_v1.json");

/// Runs every vector and returns how many it ran. Panics, listing every
/// failing case, if any disagree.
pub fn run_vectors() -> usize {
    let cases: serde_json::Value = serde_json::from_str(VECTORS).expect("vector file is JSON");
    let cases = cases.as_array().expect("vector file is a list");

    let mut failures = Vec::new();
    for case in cases {
        let id = case["id"].as_str().expect("every case has an id");
        let input = case["input"].as_str().expect("every case has an input");
        let result = canonicalize(input);

        match (case.get("canonical"), case.get("error")) {
            (Some(canonical), None) => {
                let canonical = canonical.as_str().expect("canonical is text");
                match &result {
                    Ok(audience) if audience.as_str() == canonical => {}
                    other => failures.push(format!("{id}: wanted {canonical:?}, got {other:?}")),
                }
                // The canonical form is a fixed point, and is_canonical says
                // so; the input is canonical only if it is that form.
                if !is_canonical(canonical.as_bytes()) {
                    failures.push(format!("{id}: is_canonical(canonical) is false"));
                }
                if is_canonical(input.as_bytes()) != (input == canonical) {
                    failures.push(format!("{id}: is_canonical(input) disagrees"));
                }
            }
            (None, Some(error)) => {
                let error = error.as_str().expect("error is a variant name");
                match &result {
                    Err(got) if format!("{got:?}") == error => {}
                    other => failures.push(format!("{id}: wanted error {error}, got {other:?}")),
                }
                if is_canonical(input.as_bytes()) {
                    failures.push(format!("{id}: a refused input is_canonical"));
                }
            }
            _ => failures.push(format!("{id}: needs exactly one of canonical and error")),
        }
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));
    cases.len()
}
