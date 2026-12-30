# Changelog

All notable changes to `intyga-sdk` (Rust) are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [2.5.0]

- **The approval's signed expiry is exposed.** `authorize` and `status` return `expires_at`, the exact value
  the approver signs, and `require_approval` keeps it on every result that came from a challenge, a locally
  expired wait included. It limits signing, redemption and offline verification alike. Absent against a
  gateway that does not send it. `AuthorizeResponse` and `ApprovalResult` gain
  the public field, so code that builds either with a struct literal must add it.
- The `timeout_seconds` documentation now states the range (1 to 86,400 seconds), the hosted default (120) and
  the 300-second ceiling for an AI agent's request.
- Depends on `intyga-verify` 2.6.1 (was 2.6.0). No change to verification.
- README: where the console exports the trust-anchor file, with a direct link.

## [2.4.1]

- Depends on `intyga-verify` 2.6.0 (was 2.5.0), which reports DEWP 1.3.0 late
  confirmations (§4.7.4). No change to this client's own code.

## [2.4.0]

- **Refused redemption now names its cause.** `consume` returns `Result<ConsumeResult, GatewayError>`
  where `GatewayError { status, refusal, message }` carries the closed code the gateway sends in the
  `x-intyga-refusal` response header (`AUTHORIZATION_REFUSALS`: `already_used`, `action_mismatch`,
  `expired`, `standing_lost`, `withdrawn`, …), `None` for a value outside the list or a header sent
  more than once. **Source-breaking:** the error type was `String`; `?` into `String` or
  `Box<dyn Error>` still compiles, code that binds the error as a `String` does not. The other
  methods still return `String`.
- **`withdraw(nonce, reason)`** — the requester takes a `PENDING` or `APPROVED` challenge back before
  it is redeemed (`WITHDRAW_REASONS`: `not_needed`, `execution_refused`, `superseded`; any other
  reason is refused before a request is made). The gateway refuses any later `consume` and the
  ledger records the withdrawal. It is the requester's statement, not the approver changing their
  mind, and it does not reach a receipt already fetched: that still verifies offline until its
  signed expiry.
- `ApprovalStatus::Withdrawn`: terminal, never authorizing. **Source-breaking** for an exhaustive
  `match` on `ApprovalStatus`, which is not `#[non_exhaustive]`.
- `Transport::request_with_headers` (provided method): a transport that implements only `request`
  still compiles and reports no refusal code.
- Contract shared with the TypeScript, Python, Go and Java SDKs:
  `authorization-refusal-vectors.json`.
- ADR 032 on the offline-approval surface (DIV 1.4.0 §5a), behind a new optional cargo feature `pq` (enables
  `intyga-verify/pq` and `aws-lc-rs`; off by default):
  - Trust bundles: version 3 exactly when some entry carries `requirePostQuantum: true` (only in v3,
    only as `true`, never with a hardware requirement); version 3 also admits
    `requireEnrolledDevice`. `BundlePolicy::require_post_quantum`, carried by `requirement_for*`.
    The offline-vs-ordinary key split compares keys by alias identity.
  - `verify_trust_bundle_with_pq` / `TrustBundlePqPin`: with a pinned gateway ML-DSA-65 key (AKP
    JWK) the `pqSignature` co-signature is required and verified after RS256 (`PQ_*` reasons, the
    reference's order). `load_trust_bundle` reads `gateway-pq-key.jwk.json` and
    `trust-bundle-pq.jws`; `TrustBundleFiles` gains `pq_signature` / `gateway_pq_jwk` (and
    `Default`).
  - `create_offline_challenge` refuses a post-quantum rule; a delegation never satisfies one.
  - Dual offline keys: `OfflineSigningKey::Dual(DualPrivateKey)` or a PEM with exactly two PKCS#8
    `PRIVATE KEY` blocks (P-256, then ML-DSA-65 seed-only or seed + expanded) sign an
    `ES256+ML-DSA-65` witness, never plain ES256. `sign_dual_payload`,
    `offline_signing_key_proof(_message)`, `generate_dual_offline_key` (`pq` only). Without `pq` a
    dual key is refused with `DUAL_KEY_UNSUPPORTED_REASON`. `openssl ecparam -genkey` output
    (`EC PARAMETERS` + `EC PRIVATE KEY`) keeps signing ES256.
- Depends on `intyga-verify` 2.5.0 (`ES256+ML-DSA-65` witnesses, `requirePostQuantum`, `ML-DSA-65`
  anchors; see its changelog). Enable with `intyga-sdk = { version = "2.4", features = ["pq"] }`;
  without the feature every post-quantum input is refused with a stated reason, never accepted.

## [2.3.1]

- Depends on `intyga-verify` 2.4.0 (millisecond-precise authority and platform bounds; malformed
  witnesses refused). No change to this crate's own code.

## [2.3.0]

- DIV §4.3.2 "Enrolled approver devices" on the offline-approval surface (targets DIV 1.3.0), pinned
  by the `bundle-v2-enrolled-device-*` and `enrolled-device-*` cases of
  `offline-approval-vectors.json`:
  - Trust bundles: `v` is 1, or 2 only when some policy entry carries `requireEnrolledDevice: true`
    (otherwise "unsupported trust bundle type or version"); an entry may carry the member only in a
    version 2 bundle and only as `true` ("trust bundle carries invalid or incomplete policy").
    `BundlePolicy` gains `require_enrolled_device: Option<bool>` and `requires_enrolled_device()`.
  - `requirement_for*` accepts version 1 and 2 bundles and carries `require_enrolled_device:
    Some(true)` into the resolved requirement; `create_offline_challenge` then refuses, after the
    hardware refusal: "\"<actionType>\" requires an enrolled approver device, which cannot sign
    offline — this action cannot be approved out of band (DIV §5a.3)". The requirement floor built
    from a bundle rule carries it, and a delegation is always weaker than an ordinary rule that sets it.
  - Approval-rule selection treats `requireEnrolledDevice` like `requireHardwareKey` when a rule
    would drop a baseline constraint, and includes it (absent is false) in the auto-approval equality.
  - `decode_challenge_envelope` refuses a challenge whose requirement carries `requireEnrolledDevice`
    (true, `null` or non-boolean: "cannot be canonicalized"; `false`: "not canonical"), as the
    reference does.
  - Trust-anchor files: optional `enrolledDeviceKeys` (online anchors only; every entry base64 and
    pinned under some approver's `publicKeys`), exposed as `TrustAnchorFile::enrolled_device_keys`
    and the new `trust_anchor_enrolled_device_keys` for `Expected::enrolled_device_keys`.
- Re-exported `Expected` gains `enrolled_device_keys` and `RequirementFloor` gains
  `require_enrolled_device` (see intyga-verify's changelog). Depends on `intyga-verify` 2.3.0.
- `ApprovalGuardOptions` gains the optional, RP-owned `enrolled_device_keys` (e.g. from
  `trust_anchor_enrolled_device_keys`), passed to verification as `Expected::enrolled_device_keys`; an
  empty entry is refused at construction ("intyga: approval guard enrolled_device_keys must be an
  array of non-empty base64 keys"). The guard floor may set `require_enrolled_device`. Without the
  keys, a receipt whose signed policy requires an enrolled device is refused before consumption.

## [2.2.0]

- `decode_challenge_envelope` refuses a requirement without DIV §4.3.2 types (`requiredApprovals` not
  a safe integer ≥ 1, non-boolean flags, non-string AAGUIDs or signer class) with "challenge payload
  requirement is not a valid approval requirement — refusing to sign it".
- Parity with the TypeScript reference on the offline-approval surface (pinned by
  `offline-approval-vectors.json`, which now asserts every refusal reason):
  - New `try_approver_anchor` / `try_approver_anchor_excluding` return
    `Result<ApproverTrustAnchor, String>` and refuse with the reference's text —
    `OFFLINE_INTENT_ANCHOR_UNRESTRICTED` ("offline-intent anchors require an explicit eligible DID
    restriction", checked first) and `MALFORMED_CONTROLLER_KEY_FACTS` ("Malformed controller key
    facts"). `approver_anchor` / `approver_anchor_excluding` are unchanged thin wrappers that fail
    closed with an empty anchor; `use_offline_approval` and delegation lookup use the checked forms.
  - `requirement_for` (no requester) now returns `None` for a rule with `requesterCannotApprove`:
    without the requester's signed controllers that requirement is non-conformant (DIV §5a.4). Use
    `requirement_for_requester`, or the new `requirement_for_optional_requester`.
  - `verify_trust_bundle` checks in the reference's order with its reasons: strict base64url JWS
    parts, JSON-array header/payload refused, `alg` printed as JavaScript does, "pinned gateway key
    must be an RSA JWK", tenant reason, offline-key split / `controllerKeys` /
    `requesterControllers` before policy, and the age printed with `toFixed(1)` rounding.
  - `create_offline_challenge`: reference reasons for a missing tenant, any unresolvable rule
    (including a missing controller entry), and a delegation from another tenant (now checked after
    its quorum); a malformed `credentialIssuerDid` is refused at the reference's position.
  - `decode_challenge_envelope` refuses an unsupported `v`, a v2 payload without `tenantId` and a v1
    payload with one, as shape errors; `sign_challenge_envelope` refuses a legacy v1 challenge
    before reading its expiry, with the reference's reason and key-error prefix.
  - `use_offline_approval` returns a signature-collection error unchanged.

- `OfflineApprovalOptions` carries no credential-issuer option: offline exclusions come from the
  bundle's `requesterControllers` (DIV §5a.4). Trust bundles refuse `requesterControllers: null` /
  `controllerKeys: null`, accept repeated DIDs in policy exclusion sets, and `requirement_for`
  returns policy exclusions sorted and deduplicated.
- Offline four-eyes approvals bind the requester's signed controller snapshot and optional
  credential issuer into verification; exclusion-set floors prevent downgraded receipts.
  `approver_anchor` resolves every bundle approver; the new `approver_anchor_excluding` also merges
  signed `controllerKeys` facts for excluded DIDs. Malformed `controllerKeys` are refused.

## [2.1.0]

- `Client::report_dispatched` / `submit_evidence` (DEWP 1.1 §4.7) and `ApprovalResult.execution`
  (a new field on a response struct).
- **Evidence-source helpers (DEWP 1.1 §4.7, after the October 2026 pre-publication review):**
  `build_execution_evidence(&ExecutionEvidenceInput)` builds the canonical nine-member statement —
  `sequence` (the source's gapless per-log counter, required) and `sampled_at` (defaults to
  `observed_at`, which defaults to now) included — over the SHA-256 of the approved payload, and
  refuses what a verifier refuses; `sign_execution_evidence(statement, &OfflineSigningKey)` signs it
  ES256 / IEEE P1363 for `submit_evidence`. Module `execution_evidence`, re-exported at the crate
  root; the same capability as `buildExecutionEvidence` / `signExecutionEvidence` in `@intyga/sdk`.
- **Evidence-source trust file (DEWP 1.1 §4.7.5):** `parse_evidence_sources_file(text)` loads the
  relying party's `intyga-evidence-sources` file — kept apart from the approver trust anchor — and
  `evidence_policy_from_file(&file)` turns it into the verifier's `ExecutionEvidencePolicy`, each
  `did` mapped to its keys in file order, exactly as written (a bare key, or `{key, notBefore?,
  notAfter?}`). The whole file is refused on the first problem, including a misspelt or extra member
  in a key object and a bound that is not a real `YYYY-MM-DDTHH:mm:ss.sssZ` instant, so a loaded file
  only ever yields `TrustedSourceKey::Key` or `Bounded`. Module `evidence_sources`, re-exported at
  the crate root with `ExecutionEvidencePolicy` and `TrustedSourceKey`; passes every
  `executionEvidence.trustFiles` case of the shared verifier-parity vectors, as
  `parseEvidenceSourcesFile` / `evidencePolicyFromFile` in `@intyga/sdk` do.
- `ApprovalGuard::wrap` / `call` for framework-neutral JSON tool callbacks: detached arguments,
  caller-trusted receipt verification and checked single-use consumption before execution. Optional
  DEWP dispatch reporting preserves the tool outcome; `ApprovalGuardError::Tool` retains tool errors.
  `tenant_id` is the independently trusted tenant DIV v2 receipts require, as in the Python guard.

## [2.0.0]

- Bind delegation verification to the independently expected requester; a workload cannot reuse
  another workload's otherwise valid delegation.

- **Breaking: tenant-bound DIV v2 approvals.** Requests and offline approvals carry the tenant
  established by authenticated credentials or a verified trust bundle. Receipt verification requires
  an independently trusted tenant; a receipt cannot choose its own verification context.
- Trust bundles require a nonempty signed `tenantId`; trust-anchor files may pin the expected tenant.
  Offline-intent anchors require an explicit eligible-DID restriction, so delegate keys cannot
  broaden a selected rule's approver set. Ordinary anchors keep their existing behavior.
- Includes the matched 2.0.0 verifier and shared tenant-binding and offline-approval vectors.
  Historical v1 receipts remain verifiable without a tenant expectation; new tenant-bound execution
  refuses them. Publish the full matched set and upgrade consumers before the gateway cutover.

## [1.2.0]

- **Offline approval (DIV §5a).** The SDK half of offline approval, matching the TypeScript
  reference and passing every section of the shared `offline-approval-vectors.json`
  (docs/OFFLINE-APPROVAL-SDK.md):
  - Trust bundles: `verify_trust_bundle` (RS256 compact JWS against a pinned JWK, `alg` checked,
    never chosen), `check_trust_bundle_freshness` (`expiresAt` plus the 30-day age cap),
    `save_trust_bundle` / `load_trust_bundle` (`trust-bundle.jws` + `gateway-key.jwk.json`, private
    files), `approver_anchor(bundle, limit_to_dids, purpose)` with offline signing keys admitted only
    for `BundleAnchorPurpose::OfflineIntent`, and `requirement_for` with the exact-ID (v3) policy
    selection of `approval_policy` (`validate_exact_approval_policy`, `lost_approval_constraints`,
    `select_approval_rule`).
  - Trust-anchor files: `parse_trust_anchor_file(text, purpose)` and `trust_anchor_approvers`; an
    online anchor is refused where offline approvals are verified, and the reverse.
  - Ceremony: `create_offline_challenge`, `decode_challenge_envelope` (`DIV1:`),
    `encode_signature_envelope` / `decode_signature_envelope` (`SIG1:`), `sign_challenge_envelope`
    (PKCS#8 PEM or DER, SEC1 PEM — including `openssl ecparam -genkey` output with its leading
    `EC PARAMETERS` block — or a `p256` signing key), `assemble_offline_receipt`.
  - Running it: `use_offline_approval` with `FileRedemptionStore` (exclusive-create single use),
    `pending_approvals` / `clear_pending_approval` over `<bundle_dir>/.pending`.
  - Client: `Client::require_approval_with_offline` falls back only when the gateway could not be
    asked (transport failure, 5xx, five such polling failures in a row) — never on a 4xx, `DENIED`,
    `EXPIRED`, a local error, an unreadable 2xx body or an agent-continuity request — and reports
    the new `ApprovalStatus::OfflineApproved`, never `Approved`. `Client::reconcile_offline_approvals`
    posts each buffered record to `/offline-approval/reconcile` and clears it only on a 2xx; an
    unreadable record is counted as failed, kept and named.
  - Envelopes decode strict base64url only and must hold a JSON object; a `DIV1:` payload's fields
    must have the contract's shapes (string fields, a non-blank `target`, object `params` and
    `requirement`, a `requester` with a string `did`); a supplied empty nonce or a blank target is
    refused, never replaced; delegation files are tried in file-name order; a failed
    `collect_signatures` buffers and redeems nothing.
  - Pasted envelopes, the bundle file and the target are trimmed exactly as JavaScript's
    `String.prototype.trim()` does — a leading BOM is removed, U+0085 is not — so a paste that decodes
    in one SDK decodes in all of them. `Client::authorize` trims the target it sends the same way.
- `require_approval` (with or without offline options): when five consecutive polling failures
  include a refusal (a 4xx, or an unreadable 2xx body), the first such refusal is returned rather
  than "polling failed after 5 consecutive errors", whatever the later errors were.
- **Breaking:** `Transport::request` now returns `Result<HttpResponse, TransportError>` instead of
  `Result<HttpResponse, String>`. `TransportError::NoResponse` (no HTTP response received) is the only
  failure the offline fallback treats as "could not ask"; `UnreadableBody` and `Other` never fall back,
  and `From<String>` produces `Other`, so a transport that turns a 4xx into an `Err` cannot route a
  refusal offline. Every HTTP status, 3xx/4xx/5xx included, must be returned as `Ok(HttpResponse)`.
  To migrate, change the return type and map connection-level failures to `NoResponse`
  (`.map_err(|e| e.to_string().into())` compiles, but never falls back).
- The built-in `UreqTransport` returns a non-2xx as a status (as before), classifies DNS, connection,
  proxy-connect and I/O failures as `NoResponse` and everything else as `Other`, and reports a body it
  cannot read (an I/O error mid-body, over ureq's 10 MB cap, invalid UTF-8) as `UnreadableBody`
  instead of a transport failure.
- `ApprovalStatus` gains the `OfflineApproved` variant. An exhaustive `match` on it needs a new arm;
  only `require_approval_with_offline` ever returns it.
- New direct dependencies `p256`, `sha2`, `base64`, `rsa` and `getrandom`, each already in the
  dependency graph through `intyga-verify` at the same version — no new crate is pulled in.
- Re-exports `verify_delegation`, `ApprovalRequirement`, `ApprovalWitness`, `RequesterIdentity`,
  `RequirementFloor` and `VerifiedDelegation` from the verifier, which the offline API takes and
  returns.

## [1.1.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  new `@intyga/sdk` CLI options and the `require-approval` Action update.

## [1.0.0]

- Packaging: the standalone SDK source includes the embedded verifier's license, README and changelog.

- **Breaking (I11):** `Client::new` and `Client::with_transport` now return `Result<Client, String>`
  and refuse a `gateway_url` that is not `https://`, except `http://` to a loopback host
  (`localhost`, `127.0.0.0/8`, `::1`) for local development.

- Refresh the SDK lockfile to include the verifier's existing Unicode normalization dependency.

- Refuse approvals received after the caller's monotonic wait deadline; include challenge creation
  in the wait window and cap polling sleeps to its remaining duration.

- Preserve challenge-issued agent context through approval polling for DIV continuity checks.
- Public witness lookups require no credentials and refuse non-success HTTP responses.
- Default HTTP transports use finite request timeouts and refuse redirects; caller-supplied
  transports remain the caller's responsibility.

- Rebuilt against the DIV Intent Payload's new REQUIRED `evidence` field (DIV §4.3.4), which is
  `null` in this version. No API change; receipts carry the field inside `canonicalPayload` only.

- `Client::authorize` now omits `actionType` when unset, matching the gateway's optional field
  schema instead of serializing JSON `null`.
- Re-export `ApproverTrustAnchor` alongside `Expected` — `Expected.approvers` is a required field
  of that type, so verification was previously unconstructable from this crate's re-exports alone.
- Token refresh: `Client::token` now honours the `expires_in` the gateway returns and re-exchanges
  the client credentials shortly before expiry (`min(60s, expires_in / 10)` ahead of it), and a
  `401` on a token this client exchanged itself is retried exactly once with a fresh exchange.
  Previously the exchanged token was cached for the life of the process, so a client older than
  the token's lifetime — including a `require_approval` wait longer than it — failed permanently
  until restart. An explicit `ClientOptions::token` is unchanged: it is never re-exchanged, and a
  `401` on it is still returned to the caller. A response without `expires_in` keeps the old
  cache-until-401 behaviour.


Initial public release.

- Blocking client with a pluggable `Transport` (built-in `ureq` transport behind the default
  `ureq-transport` feature); `target` is required (DIV Target Isolation).
- Re-exports the `intyga-verify` offline receipt verifier.
