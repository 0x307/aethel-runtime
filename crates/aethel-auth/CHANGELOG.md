# Changelog — aethel-auth

All notable changes to this crate are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.5.1] - 2026-12-17

- Documentation and metadata refresh: README banner and links (0x307.com/crates). No API or code change.

## [0.5.0] - 2026-12-10

Breaking. **Every signed byte changes, so 0.3 and 0.4 statements are refused**, with or
without the new `hybrid` feature. Re-sign and re-encode anything stored. The 0.4 line gets
security patches for 6 months from today. Requires aethel-core 0.8.0 and Rust 1.89.

### Breaking

- **Every statement names its algorithm.** A new `alg: Algorithm` field on `LoginProof`,
  `StepUpProof`, `Delegation`, `Approval`, `Revocation`, `Succession` and
  `DelegationRevocation` is the first byte of every `signing_input()` and the `"alg"` member
  in JSON. Wire version 3 for every type; versions 1 and 2 are refused.
- **`require_hybrid: bool`** is a new field of `VerifyParams` and a trailing argument of
  `verify_delegation`, `authorise`, `authorise_privileged`, `VerifiedDelegation::verify`,
  `verify_at_revision`, `TrustDirectory::verify_delegation`, `verify_revocation`,
  `verify_succession`, `retired_key` and `verify_delegation_revocation`. Pass `false` unless
  you accept only hybrid signatures.
- **`RevokedKeys::is_revoked` takes an `MlDsaHalf`** instead of `&[u8]`, so revoking a key
  refuses both its pure and hybrid forms. Every custom store fails to compile and needs a
  look: use `half.matches(stored_key)`, or store halves and compare `half.as_bytes()`.
- **Keys inside a statement are exactly 1,952 or 2,017 bytes**, else `Malformed`.
- **`Delegation::id()` no longer covers the signature.** Every id from 0.4 changes: re-key
  running totals and revocation lists.
- A delegation has one layout and one purpose, `AUTH_DELEGATION_V1`, with or without
  approvers.

### Added

- **`hybrid` feature**, off by default: `ML-DSA-65-ES256` (ML-DSA-65 beside ECDSA P-256,
  both must verify; `draft-ietf-jose-pq-composite-sigs-07`), with `Holder::new_hybrid` and
  `revoke_as_authority_hybrid`. A build without it refuses a hybrid statement with
  `AuthError::AlgorithmNotAccepted`. `Holder::new` stays pure ML-DSA-65.
- **Request binding for privileged operations:** `verify_privileged_login`,
  `verify_privileged_step_up`, `RequestBoundIdentity`, `authorise_privileged` and
  `compute_request_digest`.
- **`TrustDirectory` and `TrustRevision`:** a cached `VerifiedDelegation` is refused once
  the relying party's trust state changes. A forbidden key is forbidden in both forms.
- **`FileJournalNonceStore`:** nonces that survive restarts, shared by processes on one
  machine through an operating-system file lock. Keep the journal on a local disk.
- **`audience` feature**, off by default: one canonical spelling for an audience
  (`aethel_auth::audience`), adding the `idna` dependency.
- `Algorithm`, `MlDsaHalf`, `ml_dsa_half`, `ML_DSA_65_KEY_LEN`, `ES256_COMPOSITE_KEY_LEN`
  and `AuthError::AlgorithmNotAccepted`.
- Fuzz targets for `authorise` and the binary decoders.

### Known limits

- `authorise` and `check_approval` do not require request binding or a `TrustDirectory`;
  use the privileged functions where you need them.
- A request digest does not by itself tie `action` or `amount` to the request. The relying
  party derives all of them from the request it received.
- `FileJournalNonceStore` compaction does not fsync the directory.
- AI-reviewed, fuzzed, scanned; not a third-party audit.

## [0.4.0] - 2026-11-16

Breaking. Revocation reaches login and step-up and gains a per-delegation
form, an approval can come from a named approver, and the signed statements
get a canonical binary encoding. No signed byte or id of any 0.3 value
changes, and 0.3 delegations, proofs and approvals still decode and verify.
One JSON shape does change: a new `Approval` serialises its signer as
`approver_key`, which a 0.3 reader rejects, so update readers before writers.
The source changes a 0.3 caller needs are listed under Migration.

`tests/vectors/` holds the binary vectors (`wire_v1.json`, `wire_v2.json`)
and the 0.3 fixtures (`v0_3_delegations.json`), which were recorded from the
0.3.1 code before any 0.4 change.

### Breaking

- **Login and step-up check revocation.** `verify_login`,
  `verify_login_for_request` and `verify_step_up` each take
  `revoked: &R where R: RevokedKeys + ?Sized`, directly before `nonces`. A
  proof signed by a revoked key is refused with `AuthError::Revoked`. The
  check order is now: envelope, digest checks, signature, **revocation**,
  nonce claim. Revocation follows the signature, so an unauthenticated caller
  cannot learn which keys are revoked (a bad signature from a revoked key is
  still `BadSignature`), and it precedes the nonce claim, so a revoked key's
  proof never spends a nonce.
- **`authorise` and `check_approval` take `revoked_delegations`.** A new
  argument `revoked_delegations: &D where D: RevokedDelegations + ?Sized`,
  directly after `revoked: &R`. A delegation whose `id()` is in it is refused
  with `AuthError::Revoked`, checked beside the key check and before the
  signature.
- **`Approval.principal_key` is now `approver_key`.** The approval's signer
  may be a named approver as well as the principal, so the field says what it
  is. 0.3 JSON still decodes (`#[serde(alias = "principal_key")]`) and a new
  `Approval` serialises `approver_key`. `Approval::signing_input` is unchanged.
- **`Bounds` has a new field, `approvers: Vec<Vec<u8>>`.** A `Bounds { .. }`
  literal that does not end in `..Bounds::default()` needs
  `approvers: Vec::new()`. 0.3 JSON decodes, and an empty list serialises
  exactly as 0.3 did.

### Added

- **Canonical binary encoding.** `Delegation`, `LoginProof`, `Approval` and
  `DelegationRevocation` each have `to_bytes()` and
  `from_bytes(&[u8]) -> Result<Self, AuthError>`. The layout is a type tag
  (`0x01` delegation, `0x02` login proof, `0x03` approval, `0x04` delegation
  revocation), a version, then the signer key, the exact `signing_input()` and
  the signature, each with a `u32` BE length (see the `wire` module). Decoding
  is strict (trailing bytes, an unknown tag or version, a length past the end,
  a wrong-size nonce or digest and a bad option flag are all `Malformed`),
  canonical in both directions, and never allocates from an unchecked length.
  `from_bytes` checks structure only, never the signature. JSON stays
  supported.
- **Revoke one delegation by id.** `DelegationRevocation` (principal key,
  audience, delegation id, `issued_at`, signature), signed under the new
  purpose `purposes::AUTH_DELEGATION_REVOCATION_V1`, and
  `verify_delegation_revocation(&rev, &delegation, expected_audience)`. Only
  the delegation's principal can sign one: a delegate, an authority or an
  approver gets `NotAuthorised`. It has no time cutoff, and it ends that
  delegation without touching the principal's others (a key `Revocation` ends
  all of them).
- **`RevokedDelegations`**, the relying party's set of revoked delegation ids,
  implemented for `[[u8; 32]]`, `Vec<[u8; 32]>`, `HashSet<[u8; 32]>`,
  `BTreeSet<[u8; 32]>` and `Fn(&[u8; 32]) -> bool`, mirroring `RevokedKeys`.
- **`RevokedKeys` for `Vec<Vec<u8>>`**, so `&revoked` works when the set is a
  plain `Vec` as well as a slice.
- **`Holder::revoke_delegation(&delegation, issued_at)`** (behind `holder`).
  Panics, as documented, if the holder is not the delegation's principal.
- **`VerifiedDelegation`: verify once, re-check cheaply.**
  `VerifiedDelegation::verify` runs everything `authorise` runs before its
  per-attempt checks and keeps the result with no signature. `recheck`
  re-checks the audience, the window and both revoked sets without verifying
  again, and `authorise` is a `recheck` plus the delegate, action and amount
  checks. The handle has no public fields, no constructor but `verify`, no
  serde and no `Default`; its docs state the threat model (it trusts only the
  process that built it).
- **Named approvers (delegation version 2).** `Bounds::approvers` lists
  ML-DSA-65 keys that may sign an `Approval` under a delegation besides the
  principal. `check_approval` accepts the principal or a named approver; any
  other signer is `NotAuthorised`, and a signer in `revoked` is `Revoked`.
  Approvers only approve: nothing else reads the list. Content picks the
  version: empty `approvers` is version 1, byte for byte what 0.3 signs
  (signed bytes, purpose, id label and wire version `0x01`); a non-empty list
  is version 2, which signs the version 1 bytes, then a `u32` BE count and
  each approver length-prefixed, under the new
  `purposes::AUTH_DELEGATION_V2`, with id label `aethel-auth/delegation-id/v2`
  and wire version `0x02`. Adding or removing an approver needs a new
  signature (the old one is `BadSignature`). The limits, checked by
  `verify_delegation` before the signature and refused as `Malformed`: at most
  8 approvers (`MAX_APPROVERS`), none empty, no duplicates, none equal to the
  principal or delegate key. The decoder refuses a version byte that does not
  match the content.
- **`Holder::delegate_to_with_approvers`** builds a version 2 delegation.
  `Holder::delegate_to` and `Holder::approve` are unchanged.
- Test vectors in `tests/vectors/`: `wire_v1.json` (two values per type,
  including two `DelegationRevocation` values), `wire_v2.json` (two version 2
  delegations and an approval signed by a named approver) and
  `v0_3_delegations.json`.

### Changed

- The free `authorise` is now `VerifiedDelegation::verify` followed by the
  handle's `authorise`, with the same check order and the same error for every
  input.
- `verify_delegation` checks the approver limits before the signature.
- The README's "Login proofs and revocation" section and the rustdoc no longer
  say login skips revocation, and the README says an approval may come from a
  named approver, not only the principal. New README sections cover the binary
  encoding, revoking one delegation, `VerifiedDelegation` and named approvers.
- The crate's tier stays Preview.

### Migration

Source changes for a 0.3 caller. A relying party that has revoked nothing
passes an empty set, which is a statement about its state made at the call.

`verify_login`, `verify_login_for_request` and `verify_step_up` gain
`revoked`, directly before `nonces`:

```rust
// 0.3
verify_login(&proof, params, &nonces).await?;
verify_login_for_request(&proof, params, &digest, &nonces).await?;
verify_step_up(&step_up, params, &action_digest, &nonces).await?;

// 0.4
let revoked: &[Vec<u8>] = &[]; // your revoked keys
verify_login(&proof, params, revoked, &nonces).await?;
verify_login_for_request(&proof, params, &digest, revoked, &nonces).await?;
verify_step_up(&step_up, params, &action_digest, revoked, &nonces).await?;
```

`authorise` and `check_approval` gain `revoked_delegations`, directly after
`revoked`:

```rust
// 0.3
authorise(&d, aud, &principals, &revoked, &delegate, action, amount, now)?;
check_approval(&d, &a, params, &principals, &revoked, &digest, action, amt, &nonces).await?;

// 0.4
let revoked_delegations: &[[u8; 32]] = &[]; // ids you hold a DelegationRevocation for
authorise(&d, aud, &principals, &revoked, revoked_delegations, &delegate, action, amount, now)?;
check_approval(
    &d, &a, params, &principals, &revoked, revoked_delegations, &digest, action, amt, &nonces,
).await?;
```

`Bounds` has a new field. A struct literal needs `approvers: Vec::new()` or
`..Default::default()`:

```rust
// 0.3
let bounds = Bounds { actions, max_per_invocation, max_total, window_secs, approval_required_above };

// 0.4
let bounds = Bounds {
    actions, max_per_invocation, max_total, window_secs, approval_required_above,
    approvers: Vec::new(),
};
```

`Approval.principal_key` is now `approver_key`:

```rust
// 0.3
let signer = &approval.principal_key;

// 0.4
let signer = &approval.approver_key;
```

What does not change:

- 0.3 JSON still decodes, including an `Approval` that says `principal_key`.
  A new `Approval` serialises `approver_key`, so a 0.3 reader cannot read it:
  update readers before writers.
- The `id()`, `signing_input()` and signature of every 0.3 value are
  unchanged. A delegation without approvers is version 1, with the same bytes,
  purpose, id and wire encoding as 0.3.

## [0.3.1] - not published (released as part of 0.4.0)

Docs, tests and CI only. No change to the public API, to any signed bytes or
to any JSON, and none to `aethel-vault`. The only change under `src/` is
rustdoc comment lines.

### Documentation

- **README: "Login proofs and revocation".** `verify_login` and
  `verify_login_for_request` take no `RevokedKeys` and do not check
  revocation. A relying party that accepts logins checks the proof's signer
  key against its own revoked set after verifying, or uses `authorise`. The
  section shows the check. This was true of every earlier release.
- **README: "A server challenge".** How a relying party ties a login to a
  value it chose, by adding it to the request digest as one more `lp(..)`
  field and verifying with `verify_login_for_request`.
- **README: "Not in this crate".** A free-form constraints field on a
  delegation, per-action bounds beyond `Bounds`, and a session statement are
  left to the app, each with how an app does it.
- **Rustdoc:** `verify_login` and `verify_login_for_request` each say they do
  not check revocation.
- **The crate family table** in the README is the nine-crate table, with a
  "Builds on" column.

### Tests

- `tests/login_patterns.rs` (needs `holder`): a login bound to a server
  challenge is refused against a digest built from another challenge, and
  accepted against the right one; `verify_login` accepts a revoked key's
  proof, and the README's check refuses it.

### Policy

- **The yank policy is corrected.** 0.3.0 and earlier said "we never yank".
  The rule is now: fix forward, and yank only when a version can't be
  installed or would mislead, with one line under "Yanked versions" below.
  A security bug alone is not a reason to yank. See `STABILITY.md` §5, which
  is shared with `aethel-vault`. No `aethel-auth` version has been yanked.
- **Security exception.** `STABILITY.md` §2 now carries the family's general
  security exception: a fix for a security defect can ship in a patch release
  even when it would otherwise be breaking, and the changelog names the rule
  it breaks. It covers, and is wider than, the MSRV exception that 0.3.0
  already described.
- `supply-chain/audits.toml` is new: hand-written cargo-vet audits for
  0.1.0, 0.2.0 and 0.3.0, at `safe-to-run`, in the maintainer's name. Not an
  external review.

### CI

- `ci.yml` runs `pull_request` only for PRs into `main`, so stacked story
  PRs don't run CI and the merge PR does. `push` to `main` is unchanged.
- `cargo deny check advisories` passes on this tree with no change to
  `Cargo.lock` beyond the crate's own version.

### Yanked versions

None. No `aethel-auth` version is yanked.

## [0.3.0] - 2026-11-04

Breaking. The principal's approval becomes its own signed statement, and the
nonce store's keys and retention change. Each change closes a finding from the
2026-10-30 internal blind review of 0.2.0's approval.

These changes skip the deprecation cycle, under the security exception in
STABILITY.md §3: a deprecated 0.2 `check_approval` would keep accepting any
step-up from the owner over the right bytes as an approval.

**Support window.** This release opens the 0.2 line's security window: 0.2 gets
security fixes until 2027-05-04, then is unsupported. The 0.2 approval cannot
be fixed without this break, so a 0.2 user who relies on approvals moves to
0.3.

### Changed

- **An approval is its own statement**, `Approval`, signed under the new
  purpose `aethel-auth/approval/v1`. In 0.2 it was a step-up whose digest
  happened to be `approval_digest(delegation, request)`, so any owner step-up
  over bytes someone else chose was an approval, and the owner's software
  could not tell the two apart. A step-up signature now never verifies as an
  approval.
- **The approval names what it approves, in the clear:** the audience, the
  delegation id, the relying party's request digest, the action and the exact
  amount. An approval at one amount is refused at another. `approval_digest`
  is removed.
- **`check_approval` checks the delegation as well.** It now takes the
  principals the relying party recognises and its revoked keys, like
  `authorise`, and verifies the delegation's signature and window at the time
  of the approval. An approval that arrives after the delegation expired or a
  key was revoked is refused.
- **Nonces are claimed per (purpose, signer).** The key given to `NonceStore`
  is a hash of the purpose, the signer's key and the nonce, so an agent can no
  longer spend its owner's approval nonce in a login of its own. The trait is
  unchanged; existing stores keep working, and entries written by 0.2 stay
  until they expire.
- **Nonce retention depends only on the proof.** A nonce is kept until the
  earlier of the proof's expiry and `issued_at + MAX_AGE_CEILING_SECS`
  (3,600 s), plus `NONCE_SKEW_SECS` (300 s). In 0.2 it followed each caller's
  `max_age_secs` with a one-second margin, so two instances with different
  settings, or a lagging clock, let one proof be used twice. A
  `max_age_secs` above the ceiling is clamped to it.
- **`Bounds::approval_required_above` is documented as it behaves:** `None`
  means no request needs approval, and the threshold applies per request. The
  struct doc said every `None` field grants nothing.
- **This crate defines its own new purposes** under the `aethel-auth/` prefix
  it owns, instead of registering each in `aethel-core` first. The five
  existing purposes are unchanged and still re-exported from `aethel-core`.

### Added

- `Approval`, `Holder::approve(delegation, request_digest, action, amount,
  nonce, issued_at, valid_for_secs)` and `purposes::AUTH_APPROVAL_V1`.
- `retired_key`: verifies a succession and returns the outgoing key, for the
  relying party's revoked set. After a succession the old key no longer
  approves or authorises once that key is in the set.
- `MAX_AGE_CEILING_SECS` and `NONCE_SKEW_SECS`.

### Migrating from 0.2

- The principal signs `Holder::approve(&d, &request_digest, action, amount,
  nonce, issued_at, valid_for)` instead of `Holder::approve(&d,
  &request_digest, nonce, issued_at, valid_for)`. A wallet shows the action,
  amount, audience and delegation before signing.
- `check_approval(&d, &step_up, params, &request_digest, &nonces)` becomes
  `check_approval(&d, &approval, params, &principals, &revoked,
  &request_digest, action, amount, &nonces)`, with the same `principals` and
  `revoked` you pass to `authorise`.
- Nothing to change in a `NonceStore` implementation. Expect entries to live
  up to `MAX_AGE_CEILING_SECS + NONCE_SKEW_SECS` after a proof is issued.
- After verifying a succession, add `retired_key(&s, audience)?` to your
  revoked set.

## [0.2.0] - 2026-10-29

Breaking. The authorisation API now takes what the relying party knows,
instead of leaving it to documentation. Each change closes a finding from
the October internal audit of 0.1.0.

These changes skip the deprecation cycle, under the security exception in
STABILITY.md §3: a deprecated `check_approval` that still accepted a
hand-built approval, or an `authorise` that still ignored revocation, would
keep the defects working for another minor.

**Support window.** This release opens the 0.1 line's security window: 0.1
gets security fixes until 2027-04-29, then is unsupported. The 0.1 defects
fixed here are API-shape issues that cannot be patched in 0.1 without this
same break, so a 0.1 user's fix is to move to 0.2.

### Changed

- **`authorise` takes the principals the relying party recognises.** A
  delegation is signed by its own principal, so in 0.1.0 a delegation made by
  any key authorised its agent. It now takes `principals: &[Vec<u8>]` and
  refuses any other principal with `AuthError::NotAuthorised`. An empty set
  recognises nobody.
- **`authorise` takes the relying party's revocations.** A new `RevokedKeys`
  trait, implemented for a slice of keys, `HashSet` and `BTreeSet` of keys,
  and any `Fn(&[u8]) -> bool`. A delegation whose principal or delegate key is
  revoked is refused with the new `AuthError::Revoked`.
- **`amount: None` is refused under a delegation that sets any amount bound**
  (`max_per_invocation`, `max_total` or `approval_required_above`). In 0.1.0
  it skipped the ceiling and the approval check. An action with no quantity
  passes `Some(0)`. `None` is still accepted under a delegation with no amount
  bound.
- **`check_approval` verifies the approval itself.** It takes the principal's
  `StepUpProof`, the verifier's parameters, the relying party's digest of the
  request and the nonce store, and is `async`. The step-up must be signed by
  the delegation's principal over `approval_digest(delegation,
  request_digest)`, which folds in `Delegation::id`. In 0.1.0 it took an
  `AuthenticatedIdentity`, which has public fields and could be built by hand,
  and one approval passed for any delegation from the same principal.
- **`RemainingObligations` is `#[must_use]`**, and `is_clear()` no longer
  leaves revocation implied: both of its remaining duties are in the struct.

### Added

- `approval_digest` and `Holder::approve`, which builds the principal's
  approval of one request under one delegation.
- `RevokedKeys` and `AuthError::Revoked`.

### Migrating from 0.1

- `authorise(d, aud, delegate, action, amount, now)` becomes
  `authorise(d, aud, &principals, &revoked, delegate, action, amount, now)`.
  A relying party with no revocations yet passes `&[] as &[Vec<u8>]`.
- Pass `Some(0)`, not `None`, for a quantity-free action under a bounded
  delegation.
- Replace `verify_step_up` then `check_approval(d, &identity)` with
  `check_approval(d, &step_up, params, &request_digest, &nonces).await`, and
  have the principal sign with `Holder::approve` (or sign
  `approval_digest(d, &request_digest)` as the step-up's `action_digest`). A
  0.1.0-style step-up over the bare request digest is refused.

## [0.1.0] - 2026-10-26

First release. The authority layer for agents: an agent proves control of its
key on every request, and presents a delegation from its principal that bounds
what it may do.

### Added

- **`LoginProof` and `verify_login`.** A client-asserted proof bound to one
  relying party, one validity window and one nonce, signed under
  `aethel-auth/login/v1`. The verifier clamps the window with its own maximum
  age and claims the nonce atomically through a `NonceStore`.
- **Request binding for login proofs.** An optional
  `LoginProof::request_digest`, signed under the same purpose, binds a proof
  to one request. `Holder::login_for_request` makes one and
  `verify_login_for_request` checks it against the relying party's own digest
  of the request, in constant time. Plain `verify_login` refuses a proof that
  carries a digest (`AuthError::RequestDigestNotChecked`), and
  `verify_login_for_request` refuses one without (`AuthError::RequestMismatch`).
  A proof without a digest has the same signed bytes and JSON as before, so
  proofs made before the field existed still verify. The README recommends a
  canonical form: method, path and a SHA-256 of the body, length-prefixed.
- **`Delegation`, `Bounds`, `verify_delegation` and `authorise`.** A principal
  grants a delegate a list of actions, a ceiling per invocation, a total over a
  window, an approval threshold and a validity period, at one relying party.
  `authorise` returns `RemainingObligations` for what only the relying party
  can enforce: the running total and the human approval.
- **`StepUpProof` and `verify_step_up`.** The principal re-proves control for
  one action digest, which is how a request above the approval threshold is
  approved.
- **`Revocation`, `Succession`, `verify_revocation` and `verify_succession`.**
  A holder ends its own authority or names its successor; a recognised
  authority can revoke another key and never grant one.
- **`Holder`, behind the `holder` feature**, which builds every statement above
  for one audience, and `revoke_as_authority`.
- **JSON via the `serde` feature (default).** Byte fields are base64url text.
  The signature covers the length-prefixed canonical bytes, not the JSON.
- **Strict decoding: one spelling per value.** Base64url is read only in its
  canonical form, with no padding and no set trailing bits. A second spelling
  of a revoked key is refused at parse time. The older JSON number-array
  shape is behind `legacy-number-arrays`, off by default.
- **`Delegation::id()`**, a 32-byte identifier for a relying party's own
  bookkeeping: the running total, and refusing a delegation once a key is
  revoked. One id per distinct signed statement. Signing is deterministic, so
  identical terms from one principal give the same id and share one running
  total; a separate budget needs a changed term, such as `not_before`.
- **`check_approval`**, which refuses a step-up unless the delegation's
  principal signed it.
- **`aethel-auth-cli`** (not published): `new`, `show`, `login`, `step-up`,
  `delegate` (with `--max-total` and `--window-secs`), `revoke`, `succeed` and
  `recover`.

### Features

- Default: `std` and `serde`. `holder` and `legacy-number-arrays` are opt-in.
- `verify` enables nothing. Verification is always built, so there was
  nothing to gate. The feature is kept, and is no longer in `default`, so a
  manifest that names it (`features = ["std", "verify", "serde"]`) still
  resolves.

### Not in this release

- **Sessions, session request binding, enrolment and the directory**, the flow for a
  person at a browser that cannot sign. `LoginProof::session_commitment` is
  reserved for it and is always `None` from this release's holder, so adding
  that flow later does not change what an agent signs.
- **Sub-delegation.** Deliberately absent.

### Requires

- The `std` feature. It is on by default, and a build without it is a
  `compile_error!` that says why: `aethel-core` 0.7 also builds as a
  `cdylib`, which cannot link without std. `no_std` support can be added
  later without breaking a build that has `std`.
- `aethel-core` 0.7.5 or later. 0.7.2 is the first release that registers
  this crate's purposes. 0.7.5 moves aethel-core to pqc-sig 0.5 with
  byte-identical outputs, so an app that asks for 0.7.4 still builds.
- Rust 1.87 (MSRV). `ctutils` below 0.4.4 has RUSTSEC-2026-0385, a
  constant-time failure reached through pqc-sig's ML-DSA. Every fixed
  `ctutils` needs Rust 1.87. This crate names `ctutils >= 0.4.4` as a direct
  floor, as pqc-sig 0.5.1 and aethel-vault 0.3.3 do.

### Version policy

This crate never yanks. A security defect is fixed forward and reported as a
RustSec advisory. A legacy line gets 6 months of security patches from the
day its successor line ships. A security fix may raise the MSRV in a patch
release, and the changelog says so. See the README and the family's
STABILITY.md. Nothing was yanked; this is the first release.
