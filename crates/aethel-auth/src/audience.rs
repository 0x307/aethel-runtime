//! The canonical audience form.
//!
//! An audience names the one relying party (or one service of it) a statement
//! is for. [`crate::verify_delegation`] compares it **byte for byte** and does
//! no normalising: normalising at check time is a known source of bugs. So the
//! normalising happens once, where an audience is *created*: the seller's pin
//! and the owner's grant. This module is that one place.
//!
//! Enabled by the non-default `audience` feature. A verifier that only
//! compares audiences does not need it and does not pay for it (it adds the
//! `idna` crate, for internationalised host names).
//!
//! # The grammar
//!
//! An audience is exactly one of:
//!
//! 1. **An origin with an optional path:** `https://` host, optional
//!    `:port`, optional path. `http://` is accepted only for `localhost`,
//!    `127.0.0.1` and `[::1]`, with any port.
//! 2. **A URN:** `urn:` followed by printable ASCII with no upper-case
//!    letters and no whitespace, such as `urn:aethel-verify:local`.
//!
//! # What [`canonicalize`] fixes
//!
//! Only what cannot change which resource is meant:
//!
//! - the case of the scheme and of the host;
//! - the default port (`:443` for https, `:80` for http), and leading zeros
//!   in any other port;
//! - one trailing slash, and the bare `/` path;
//! - percent-encoding: escaped unreserved characters
//!   (`A-Z a-z 0-9 - . _ ~`) are decoded, every other escape uses upper-case
//!   hex, non-ASCII characters are UTF-8 percent-encoded, and ASCII
//!   characters not allowed in a path are percent-encoded;
//! - internationalised host names, which become punycode (`xn--`).
//!
//! Path case is **kept**: `/Payments` and `/payments` are different
//! audiences.
//!
//! # What it refuses
//!
//! Everything else, with one [`AudienceError`] variant per reason: a query, a
//! fragment, user info, `.` and `..` segments (also when percent-encoded),
//! empty segments (`//`), `http://` for a non-local host, IP literals under
//! https, a trailing dot, an escape or an empty label in the host, a bad
//! port, control characters and spaces, a URN with upper case, and input that
//! is too long. These are the places where two spellings of one thing hide,
//! so none of them is repaired.
//!
//! The parser is written by hand over this grammar. A WHATWG URL parser would
//! silently repair several of the refused cases (resolving `..`, for one),
//! which is exactly what this form must not do.
//!
//! # No prefix matching
//!
//! An audience for `https://api.example.com/payments` does not cover
//! `/payments/refunds`, and `/pay` never matches `/payments`. This module
//! only canonicalises; the comparison stays byte for byte in
//! [`crate::verify_delegation`].
//!
//! # Example
//!
//! ```
//! use aethel_auth::audience::{canonicalize, AudienceError};
//!
//! let a = canonicalize("https://API.Example.com:443/%70ayments/").unwrap();
//! assert_eq!(a.as_str(), "https://api.example.com/payments");
//!
//! assert_eq!(
//!     canonicalize("https://api.example.com/a/../payments"),
//!     Err(AudienceError::PathDotSegment),
//! );
//! ```

use core::fmt;

/// Input longer than this many bytes is refused before parsing.
pub const MAX_INPUT_BYTES: usize = 4096;

/// A canonical audience longer than this many bytes is refused. It matches
/// Verify's limit on a pinned audience.
pub const MAX_CANONICAL_BYTES: usize = 512;

const MAX_HOST_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// A canonical audience: the only form the derivation and the byte-for-byte
/// delegation check should ever see.
///
/// Built only by [`canonicalize`] or by `TryFrom<&str>`, which refuses input
/// that is not already canonical. There is no way to wrap arbitrary bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Audience(String);

impl Audience {
    /// The canonical audience as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The canonical audience as bytes. These are the bytes a delegation
    /// carries and the bytes a derivation takes (length-prefixed).
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// The canonical audience as an owned string.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for Audience {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<[u8]> for Audience {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<str> for Audience {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl TryFrom<&str> for Audience {
    type Error = AudienceError;

    /// Accepts only input that is already canonical.
    ///
    /// Anything [`canonicalize`] would change is refused with
    /// [`AudienceError::NotCanonical`], and anything it would refuse keeps its
    /// own error. Use [`canonicalize`] to fix input; use this where a
    /// non-canonical value is a bug, such as a pin read back from storage.
    fn try_from(input: &str) -> Result<Self, Self::Error> {
        let canonical = canonicalize(input)?;
        if canonical.as_str() == input {
            Ok(canonical)
        } else {
            Err(AudienceError::NotCanonical)
        }
    }
}

/// Why an input is not an audience. One variant per reason.
///
/// Match on the variant, never on the text of [`fmt::Display`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AudienceError {
    /// The input is empty.
    Empty,
    /// The input is longer than [`MAX_INPUT_BYTES`].
    InputTooLong,
    /// The canonical form is longer than [`MAX_CANONICAL_BYTES`].
    CanonicalTooLong,
    /// An ASCII control character or a space appears in the input.
    ControlOrSpace,
    /// The scheme is not `https`, `http` or `urn`.
    UnsupportedScheme,
    /// A bare `name:rest` such as `aethel-verify:local`. Write it as
    /// `urn:aethel-verify:local`.
    MissingUrnPrefix,
    /// `http://` for a host other than `localhost`, `127.0.0.1` and `[::1]`.
    HttpNotLocal,
    /// The authority has user info (`user@host`).
    UserInfo,
    /// The audience has a query (`?`).
    Query,
    /// The audience has a fragment (`#`).
    Fragment,
    /// The host is empty.
    EmptyHost,
    /// The host ends with a dot.
    HostTrailingDot,
    /// The host has an empty label (`a..b` or a leading dot).
    EmptyLabel,
    /// The host has a percent escape.
    HostEscape,
    /// The host has a character that is not a letter, digit, hyphen or dot,
    /// or a bracket outside an IPv6 literal.
    InvalidHostChar,
    /// A label starts or ends with a hyphen.
    LabelHyphen,
    /// A label is longer than 63 bytes (after punycode).
    LabelTooLong,
    /// The host is longer than 253 bytes (after punycode).
    HostTooLong,
    /// The host is not a valid internationalised domain name.
    InvalidIdn,
    /// An https audience whose host is an IP address. Use a DNS name.
    IpLiteralNotAllowed,
    /// The port is empty (`host:`).
    PortEmpty,
    /// The port has something other than digits.
    PortNotNumeric,
    /// The port is 0 or above 65535.
    PortOutOfRange,
    /// A path segment is `.` or `..`, also when written with escapes.
    PathDotSegment,
    /// A path segment is empty (`//`, or more than one trailing slash).
    PathEmptySegment,
    /// A percent sign not followed by two hex digits.
    BadEscape,
    /// `urn:` with nothing after it.
    UrnEmpty,
    /// A URN has an upper-case letter, or `URN:` is not lower case.
    UrnNotLowercase,
    /// A URN has a non-ASCII character.
    UrnNotAscii,
    /// [`TryFrom<&str>`](Audience#impl-TryFrom%3C%26str%3E-for-Audience)
    /// only: the input is valid but not already canonical.
    NotCanonical,
}

impl fmt::Display for AudienceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Empty => "the audience is empty",
            Self::InputTooLong => "the audience is longer than 4096 bytes",
            Self::CanonicalTooLong => "the canonical audience is longer than 512 bytes",
            Self::ControlOrSpace => "the audience has a control character or a space",
            Self::UnsupportedScheme => "the audience must start with https://, http:// or urn:",
            Self::MissingUrnPrefix => {
                "a name that is not a website must be a URN: add the urn: prefix"
            }
            Self::HttpNotLocal => {
                "http:// is only accepted for localhost, 127.0.0.1 and [::1]; use https://"
            }
            Self::UserInfo => "the audience has user info (user@host)",
            Self::Query => "the audience has a query (?)",
            Self::Fragment => "the audience has a fragment (#)",
            Self::EmptyHost => "the host is empty",
            Self::HostTrailingDot => "the host ends with a dot",
            Self::EmptyLabel => "the host has an empty label",
            Self::HostEscape => "the host has a percent escape",
            Self::InvalidHostChar => "the host has a character that is not allowed in a host name",
            Self::LabelHyphen => "a host label starts or ends with a hyphen",
            Self::LabelTooLong => "a host label is longer than 63 bytes",
            Self::HostTooLong => "the host is longer than 253 bytes",
            Self::InvalidIdn => "the host is not a valid internationalised domain name",
            Self::IpLiteralNotAllowed => "an https audience must use a DNS name, not an IP address",
            Self::PortEmpty => "the port is empty",
            Self::PortNotNumeric => "the port is not a number",
            Self::PortOutOfRange => "the port must be from 1 to 65535",
            Self::PathDotSegment => "the path has a . or .. segment",
            Self::PathEmptySegment => "the path has an empty segment",
            Self::BadEscape => "a percent sign is not followed by two hex digits",
            Self::UrnEmpty => "the URN has nothing after urn:",
            Self::UrnNotLowercase => "a URN must be lower case",
            Self::UrnNotAscii => "a URN must be ASCII",
            Self::NotCanonical => "the audience is valid but not in canonical form",
        };
        f.write_str(text)
    }
}

impl std::error::Error for AudienceError {}

/// Turn what an owner or a seller typed into the canonical audience, or say
/// why it cannot be one.
///
/// Fixes only what the module docs list; refuses the rest. Never panics, on
/// any input. The result is at most [`MAX_CANONICAL_BYTES`] long.
///
/// ```
/// use aethel_auth::audience::canonicalize;
///
/// for spelling in [
///     "https://API.Example.com:443/",
///     "https://api.example.com/",
///     "https://api.example.com",
/// ] {
///     assert_eq!(canonicalize(spelling).unwrap().as_str(), "https://api.example.com");
/// }
/// ```
pub fn canonicalize(input: &str) -> Result<Audience, AudienceError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(AudienceError::InputTooLong);
    }
    if input.is_empty() {
        return Err(AudienceError::Empty);
    }
    if input.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(AudienceError::ControlOrSpace);
    }

    let out = if starts_with_ci(input, "urn:") {
        canonical_urn(input)?
    } else if starts_with_ci(input, "https://") {
        canonical_origin(&input[8..], Scheme::Https)?
    } else if starts_with_ci(input, "http://") {
        canonical_origin(&input[7..], Scheme::Http)?
    } else {
        return Err(unsupported_or_missing_urn(input));
    };

    if out.len() > MAX_CANONICAL_BYTES {
        return Err(AudienceError::CanonicalTooLong);
    }
    Ok(Audience(out))
}

/// True exactly when [`canonicalize`] accepts `input` and returns the same
/// bytes. Input that is not UTF-8 is never canonical.
///
/// ```
/// use aethel_auth::audience::is_canonical;
///
/// assert!(is_canonical(b"https://api.example.com/payments"));
/// assert!(!is_canonical(b"https://api.example.com/payments/"));
/// assert!(!is_canonical(&[0xff, 0xfe]));
/// ```
pub fn is_canonical(input: &[u8]) -> bool {
    match core::str::from_utf8(input) {
        Ok(text) => match canonicalize(text) {
            Ok(audience) => audience.as_bytes() == input,
            Err(_) => false,
        },
        Err(_) => false,
    }
}

// ── Parser ───────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Https,
    Http,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }
}

fn starts_with_ci(input: &str, prefix: &str) -> bool {
    input
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// For input that does not start with a supported scheme: a bare
/// `name:rest` (which the owner tool can suggest as a URN), or just
/// unsupported.
fn unsupported_or_missing_urn(input: &str) -> AudienceError {
    let Some((token, rest)) = input.split_once(':') else {
        return AudienceError::UnsupportedScheme;
    };
    let scheme_like = token
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    let authority_follows = rest.starts_with("//");
    // `localhost:8787` and `api.example.com:443/x` are a host and a port with
    // no scheme, not a URN that lacks its prefix.
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let port_like = digits > 0 && matches!(rest.as_bytes().get(digits), None | Some(b'/'));
    if scheme_like && !rest.is_empty() && !authority_follows && !port_like {
        AudienceError::MissingUrnPrefix
    } else {
        AudienceError::UnsupportedScheme
    }
}

fn canonical_urn(input: &str) -> Result<String, AudienceError> {
    // `input` starts with "urn:" in some case; only the lower-case spelling is
    // accepted. Whitespace and controls were refused before this point.
    if !input.starts_with("urn:") {
        return Err(AudienceError::UrnNotLowercase);
    }
    let rest = &input[4..];
    if rest.is_empty() {
        return Err(AudienceError::UrnEmpty);
    }
    if !rest.is_ascii() {
        return Err(AudienceError::UrnNotAscii);
    }
    if rest.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(AudienceError::UrnNotLowercase);
    }
    Ok(input.to_owned())
}

/// `after_scheme` is everything after `https://` or `http://`.
fn canonical_origin(after_scheme: &str, scheme: Scheme) -> Result<String, AudienceError> {
    // The authority ends at the first `/`, `?` or `#`.
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, rest) = after_scheme.split_at(authority_end);

    if authority.contains('@') {
        return Err(AudienceError::UserInfo);
    }

    let (host, port) = split_host_port(authority)?;
    if host.is_empty() {
        return Err(AudienceError::EmptyHost);
    }

    let host = match scheme {
        Scheme::Https => canonical_dns_host(host)?,
        Scheme::Http => local_host(host)?,
    };
    let port = canonical_port(port, scheme)?;

    let path = canonical_path(rest)?;

    let mut out = String::with_capacity(scheme.name().len() + 3 + host.len() + 6 + path.len());
    out.push_str(scheme.name());
    out.push_str("://");
    out.push_str(&host);
    if let Some(port) = port {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(&path);
    Ok(out)
}

/// Splits `host[:port]`, or `[v6][:port]`. The port, when the colon is
/// present, is the (possibly empty) text after it.
fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), AudienceError> {
    if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return Err(AudienceError::InvalidHostChar);
        };
        let (host, after) = authority.split_at(close + 1);
        return match after.strip_prefix(':') {
            Some(port) => Ok((host, Some(port))),
            None if after.is_empty() => Ok((host, None)),
            None => Err(AudienceError::InvalidHostChar),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((authority, None)),
    }
}

/// The host of an `http://` audience: one of three development hosts.
fn local_host(host: &str) -> Result<String, AudienceError> {
    let lower = host.to_ascii_lowercase();
    match lower.as_str() {
        "localhost" | "127.0.0.1" | "[::1]" => Ok(lower),
        _ => Err(AudienceError::HttpNotLocal),
    }
}

/// The host of an `https://` audience: a DNS name, lower case, punycode.
fn canonical_dns_host(host: &str) -> Result<String, AudienceError> {
    if host.starts_with('[') {
        return Err(AudienceError::IpLiteralNotAllowed);
    }
    if host.contains('%') {
        return Err(AudienceError::HostEscape);
    }
    if host.ends_with('.') {
        return Err(AudienceError::HostTrailingDot);
    }
    if host
        .bytes()
        .any(|b| b.is_ascii() && !(b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        return Err(AudienceError::InvalidHostChar);
    }
    if host.split('.').any(str::is_empty) {
        return Err(AudienceError::EmptyLabel);
    }

    // Names that are plain ASCII skip the IDNA mapping, which would only
    // lower-case them. A label that claims to be punycode (`xn--`) is checked
    // by IDNA even in ASCII, so a malformed one is refused rather than kept.
    let needs_idna = !host.is_ascii() || host.split('.').any(|label| starts_with_ci(label, "xn--"));
    let ascii = if needs_idna {
        idna::uts46::Uts46::new()
            .to_ascii(
                host.as_bytes(),
                idna::uts46::AsciiDenyList::STD3,
                idna::uts46::Hyphens::Allow,
                idna::uts46::DnsLength::Ignore,
            )
            .map_err(|_| AudienceError::InvalidIdn)?
            .into_owned()
    } else {
        host.to_ascii_lowercase()
    };

    validate_ascii_host(&ascii)?;

    if looks_like_ip(&ascii) {
        return Err(AudienceError::IpLiteralNotAllowed);
    }
    Ok(ascii)
}

/// Checks run on the host after mapping and punycode, so they describe the
/// bytes that will be in the audience.
fn validate_ascii_host(host: &str) -> Result<(), AudienceError> {
    if host.is_empty() {
        return Err(AudienceError::EmptyHost);
    }
    if host.ends_with('.') {
        return Err(AudienceError::HostTrailingDot);
    }
    if host
        .bytes()
        .any(|b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'))
    {
        return Err(AudienceError::InvalidHostChar);
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err(AudienceError::EmptyLabel);
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(AudienceError::LabelTooLong);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(AudienceError::LabelHyphen);
        }
    }
    if host.len() > MAX_HOST_BYTES {
        return Err(AudienceError::HostTooLong);
    }
    Ok(())
}

/// A host whose last label is numeric is an IPv4 address to every URL parser
/// (`127.0.0.1`, `127.1`, `0x7f.1`), whatever DNS would say. Refuse them all.
fn looks_like_ip(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or("");
    if last.is_empty() {
        return false;
    }
    if last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

/// The port to write, if any: the default is dropped, others lose their
/// leading zeros.
fn canonical_port(port: Option<&str>, scheme: Scheme) -> Result<Option<u16>, AudienceError> {
    let Some(text) = port else {
        return Ok(None);
    };
    if text.is_empty() {
        return Err(AudienceError::PortEmpty);
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AudienceError::PortNotNumeric);
    }
    let digits = text.trim_start_matches('0');
    if digits.is_empty() || digits.len() > 5 {
        return Err(AudienceError::PortOutOfRange);
    }
    let value: u32 = digits.parse().map_err(|_| AudienceError::PortOutOfRange)?;
    if value == 0 || value > 65_535 {
        return Err(AudienceError::PortOutOfRange);
    }
    // In range, so the conversion cannot fail; refuse rather than unwrap.
    let value = u16::try_from(value).map_err(|_| AudienceError::PortOutOfRange)?;
    Ok(if value == scheme.default_port() {
        None
    } else {
        Some(value)
    })
}

/// `rest` is what follows the authority: empty, or starting with `/`, `?` or
/// `#`. Returns the canonical path with its leading slash, or an empty string
/// for no path.
fn canonical_path(rest: &str) -> Result<String, AudienceError> {
    if let Some(at) = rest.find(['?', '#']) {
        return Err(if rest.as_bytes()[at] == b'?' {
            AudienceError::Query
        } else {
            AudienceError::Fragment
        });
    }
    if rest.is_empty() || rest == "/" {
        return Ok(String::new());
    }

    // `rest` starts with `/`: the authority ended at a slash, since `?` and
    // `#` were handled above.
    let mut segments: Vec<&str> = rest.get(1..).unwrap_or("").split('/').collect();
    // One trailing slash is dropped. A second leaves an empty segment, which
    // is refused below.
    if segments.len() > 1 && segments.last() == Some(&"") {
        segments.pop();
    }

    let mut out = String::with_capacity(rest.len() + 8);
    for segment in segments {
        if segment.is_empty() {
            return Err(AudienceError::PathEmptySegment);
        }
        let normalised = normalise_segment(segment)?;
        if normalised == "." || normalised == ".." {
            return Err(AudienceError::PathDotSegment);
        }
        out.push('/');
        out.push_str(&normalised);
    }
    Ok(out)
}

/// Characters that may appear in a path segment as themselves (RFC 3986
/// `pchar` without the percent escape): unreserved, sub-delimiters, `:`, `@`.
fn is_literal_path_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn push_escape(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(b >> 4)]));
    out.push(char::from(HEX[usize::from(b & 0x0f)]));
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes escaped unreserved characters, upper-cases the other escapes,
/// and encodes what a path may not contain. Decoding happens here, before the
/// caller's dot-segment check, so `%2E%2E` is seen as `..`.
fn normalise_segment(segment: &str) -> Result<String, AudienceError> {
    let bytes = segment.as_bytes();
    let mut out = String::with_capacity(segment.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            let high = bytes.get(i + 1).copied().and_then(hex_value);
            let low = bytes.get(i + 2).copied().and_then(hex_value);
            let (Some(high), Some(low)) = (high, low) else {
                return Err(AudienceError::BadEscape);
            };
            let decoded = (high << 4) | low;
            if is_unreserved(decoded) {
                out.push(char::from(decoded));
            } else {
                push_escape(&mut out, decoded);
            }
            i += 3;
        } else if is_literal_path_byte(b) {
            out.push(char::from(b));
            i += 1;
        } else {
            // Another ASCII character, or one byte of a UTF-8 sequence: both
            // are written as an escape. `segment` is valid UTF-8, so the
            // bytes of a non-ASCII character come out as its UTF-8 encoding.
            push_escape(&mut out, b);
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_documented_spellings_agree() {
        for spelling in [
            "https://API.Example.com:443/",
            "https://api.example.com/",
            "https://api.example.com",
        ] {
            assert_eq!(
                canonicalize(spelling).unwrap().as_str(),
                "https://api.example.com"
            );
        }
    }

    #[test]
    fn an_audience_is_not_constructible_from_non_canonical_text() {
        assert_eq!(
            Audience::try_from("https://api.example.com/"),
            Err(AudienceError::NotCanonical)
        );
        assert!(Audience::try_from("https://api.example.com").is_ok());
        assert_eq!(
            Audience::try_from("https://api.example.com/?x"),
            Err(AudienceError::Query)
        );
    }

    #[test]
    fn display_is_not_the_contract() {
        // Every variant has some text; callers match on the variant.
        assert!(!AudienceError::PathDotSegment.to_string().is_empty());
    }
}
