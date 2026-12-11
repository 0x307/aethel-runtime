//! The canonical audience form: shared vectors and properties.
//!
//! Needs the `audience` feature. The vectors live in
//! `tests/vectors/audience_v1.json` and also run under WASM
//! (`tests/audience_wasm.rs`). The property tests need proptest, which is a
//! native-only dev-dependency, so this file is empty on wasm32.
#![cfg(not(target_arch = "wasm32"))]

mod audience_support;

use aethel_auth::audience::{
    canonicalize, is_canonical, Audience, AudienceError, MAX_CANONICAL_BYTES,
};
use proptest::prelude::*;

#[test]
fn the_shared_vectors_all_pass() {
    let ran = audience_support::run_vectors();
    assert!(ran >= 60, "the vector file shrank to {ran} cases");
}

/// The vector file covers every acceptance criterion by id prefix, so
/// deleting a group of cases fails here instead of passing quietly.
#[test]
fn the_vectors_cover_every_criterion_and_rule() {
    let text = include_str!("vectors/audience_v1.json");
    let cases: serde_json::Value = serde_json::from_str(text).unwrap();
    let ids: Vec<&str> = cases
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    for prefix in [
        "ac1-", "ac2-", "ac3-", "ac4-", "ac5-", "port-", "host-", "path-", "http-", "scheme-",
    ] {
        assert!(
            ids.iter().filter(|id| id.starts_with(prefix)).count() >= 4,
            "fewer than 4 vectors with prefix {prefix}"
        );
    }
    // Every error variant that canonicalize can return appears at least once.
    let wanted_errors = [
        "Empty",
        "InputTooLong",
        "CanonicalTooLong",
        "ControlOrSpace",
        "UnsupportedScheme",
        "MissingUrnPrefix",
        "HttpNotLocal",
        "UserInfo",
        "Query",
        "Fragment",
        "EmptyHost",
        "HostTrailingDot",
        "EmptyLabel",
        "HostEscape",
        "InvalidHostChar",
        "LabelHyphen",
        "LabelTooLong",
        "HostTooLong",
        "InvalidIdn",
        "IpLiteralNotAllowed",
        "PortEmpty",
        "PortNotNumeric",
        "PortOutOfRange",
        "PathDotSegment",
        "PathEmptySegment",
        "BadEscape",
        "UrnEmpty",
        "UrnNotLowercase",
        "UrnNotAscii",
    ];
    for variant in wanted_errors {
        assert!(
            cases
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["error"].as_str() == Some(variant)),
            "no vector for AudienceError::{variant}"
        );
    }
}

/// Positive controls for the criteria that say "distinct": different
/// audiences stay different, so a canonicaliser that folded everything to one
/// value would not pass.
#[test]
fn distinct_audiences_stay_distinct() {
    let a = |s: &str| canonicalize(s).unwrap();
    assert_ne!(
        a("https://api.example.com/Payments"),
        a("https://api.example.com/payments")
    );
    assert_ne!(
        a("https://api.example.com/pay"),
        a("https://api.example.com/payments")
    );
    assert_ne!(
        a("https://api.example.com:8443"),
        a("https://api.example.com")
    );
    assert_ne!(
        a("https://api.example.com/a%2Fb"),
        a("https://api.example.com/a/b")
    );
    assert_ne!(a("urn:sagp"), a("urn:sagp2"));
}

#[test]
fn try_from_takes_only_canonical_text() {
    assert!(Audience::try_from("https://api.example.com/payments").is_ok());
    assert_eq!(
        Audience::try_from("https://api.example.com/payments/"),
        Err(AudienceError::NotCanonical)
    );
    assert_eq!(
        Audience::try_from("https://api.example.com/payments?x=1"),
        Err(AudienceError::Query)
    );
}

#[test]
fn is_canonical_refuses_bytes_that_are_not_text() {
    assert!(!is_canonical(&[0xff, 0xfe, 0xfd]));
    assert!(!is_canonical(b"https://api.example.com/\xff"));
    assert!(!is_canonical(b""));
}

#[test]
fn a_few_hostile_inputs_do_not_panic() {
    for input in [
        "\u{0}",
        "https://",
        "https://[",
        "https://[]",
        "https://[::1]:",
        "https://a:",
        "https://@",
        "https://a/%",
        "https://a/%%%",
        "http://:",
        "urn:\u{10ffff}",
        "\u{10ffff}",
        "https://\u{10ffff}.example",
        "https://xn--",
        "https://xn--.example",
        "https://a.example/\u{10ffff}",
        "https://\u{3002}",
    ] {
        let _ = canonicalize(input);
    }
}

fn is_ok_and_idempotent(input: &str) -> bool {
    match canonicalize(input) {
        Ok(first) => {
            let again = canonicalize(first.as_str());
            again.as_ref() == Ok(&first)
                && is_canonical(first.as_bytes())
                && Audience::try_from(first.as_str()).is_ok()
                && first.as_bytes().len() <= MAX_CANONICAL_BYTES
        }
        Err(_) => true,
    }
}

/// URL-shaped strings, so the generator reaches past the scheme check.
fn urlish() -> impl Strategy<Value = String> {
    let prefix = prop::sample::select(vec![
        "https://", "HTTPS://", "http://", "urn:", "URN:", "", "https:", "ftp://",
    ]);
    let body = "[a-zA-Z0-9:/%.?#@\\[\\]\\\\ \\-_~!$&'()*+,;=é中😀\u{3002}\u{0}\u{7f}]{0,80}";
    (prefix, body).prop_map(|(p, b)| format!("{p}{b}"))
}

/// Percent-heavy paths, which is where the interesting rules are.
fn escapey() -> impl Strategy<Value = String> {
    let piece = prop::sample::select(vec![
        "a", "B", "%41", "%7e", "%2F", "%2f", "%2E", "%2e", ".", "..", "/", "//", "%G1", "%4", "é",
        " ", "%20", "x", "~",
    ]);
    prop::collection::vec(piece, 0..12)
        .prop_map(|pieces| format!("https://a.example.com/{}", pieces.concat()))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn canonicalize_is_idempotent_on_arbitrary_text(input in any::<String>()) {
        prop_assert!(is_ok_and_idempotent(&input));
    }

    #[test]
    fn canonicalize_is_idempotent_on_url_shaped_text(input in urlish()) {
        prop_assert!(is_ok_and_idempotent(&input));
    }

    #[test]
    fn canonicalize_is_idempotent_on_escape_heavy_paths(input in escapey()) {
        prop_assert!(is_ok_and_idempotent(&input));
    }

    /// `is_canonical(canonicalize(x))` for every x that canonicalises, and the
    /// two functions agree on every input.
    #[test]
    fn is_canonical_agrees_with_canonicalize(input in urlish()) {
        let expected = canonicalize(&input)
            .map(|a| a.as_str() == input)
            .unwrap_or(false);
        prop_assert_eq!(is_canonical(input.as_bytes()), expected);
    }

    /// Whatever goes in, an accepted audience has none of the shapes the form
    /// refuses.
    #[test]
    fn an_accepted_audience_has_no_refused_shape(input in prop_oneof![urlish(), escapey()]) {
        if let Ok(a) = canonicalize(&input) {
            let s = a.as_str();
            prop_assert!(s.len() <= MAX_CANONICAL_BYTES);
            prop_assert!(s.bytes().all(|b| b > 0x20 && b < 0x7f), "not printable ASCII: {s:?}");
            if let Some(rest) = s.strip_prefix("https://").or_else(|| s.strip_prefix("http://")) {
                // `@` is a legal path character; user info is only refused in
                // the authority, which ends at the first slash.
                let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                prop_assert!(!authority.contains(['@', '\\', '%', '?', '#']));
                prop_assert!(!rest.contains(['?', '#', '\\']));
                prop_assert!(!rest.ends_with('/'));
                prop_assert!(!rest.contains("//"));
                prop_assert!(path.split('/').all(|seg| seg != "." && seg != ".."));
            } else {
                prop_assert!(s.starts_with("urn:"));
                prop_assert!(!s.bytes().any(|b| b.is_ascii_uppercase()));
            }
        }
    }

    /// Writing any ASCII character of a segment as `%XX` (either case) does
    /// not change the canonical form unless it was a reserved or unsafe
    /// character, in which case the escape stays, in upper case.
    #[test]
    fn escaping_an_unreserved_character_changes_nothing(
        seg in "[a-zA-Z0-9]{1,8}",
        idx in 0usize..8,
        lower in any::<bool>(),
    ) {
        let i = idx % seg.len();
        let c = seg.as_bytes()[i];
        let hex = if lower { format!("{c:02x}") } else { format!("{c:02X}") };
        let escaped = format!("{}%{hex}{}", &seg[..i], &seg[i + 1..]);
        let plain = canonicalize(&format!("https://a.example.com/{seg}")).unwrap();
        let via_escape = canonicalize(&format!("https://a.example.com/{escaped}")).unwrap();
        prop_assert_eq!(plain, via_escape);
    }
}
