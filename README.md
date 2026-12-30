# intyga-sdk — INTYGA client for Rust

[![Release gated by INTYGA](https://www.intyga.com/badges/release-gated-by-intyga.svg)](https://www.intyga.com/use-cases/package-publishing)

Gate any high-risk backend action behind a real human approval. The primitive is uniform: **request a challenge → a human approves with a passkey or security key → poll until resolved** — the same client works for scripts, pipelines, and AI agents.

The example below uses a human or `SERVICE` key. `AI_AGENT` keys must include
`AuthorizeOptions.agent_context`; the executing service must independently check live configuration,
the signed session sequence and aggregate, and a budget across sessions (DIV §4.3.6).

This crate **bundles the offline verifier**, re-exporting it, so you can request an approval *and* independently verify the receipt without adding a second dependency.

> The standalone verifier also ships on its own as [`intyga-verify`](https://github.com/intyga-dev/verify-rust).

## Add it

```sh
cargo add intyga-sdk
```

The optional `pq` feature (ADR 032; adds `aws-lc-rs`, which needs a C compiler) verifies
`ES256+ML-DSA-65` dual witnesses and a trust bundle's ML-DSA-65 `pqSignature`, and signs with dual
offline keys. Without it those are refused as unsupported, and the default dependency set is
unchanged.

## Require a human approval before a high-risk action

The approver keys, the WebAuthn origin and the RP ID below can all come from one file, the
**trust anchor**. An administrator exports it in the INTYGA console: open **Governance → Approval Rules**, expand
**Export trust anchor for independent verification** and select **Download**
([direct link](https://app.intyga.com/approvals?open=trust-anchor)). Review it and ship it with your
deployment; never take these values from a receipt.

```rust
use intyga_sdk::{
    verify_approval_receipt_with_options, ApprovalStatus, AuthorizeOptions, Client, ClientOptions,
    Expected, RequireApprovalOptions, VerifyOptions,
};
use serde_json::json;

let mut client = Client::new(ClientOptions {
    gateway_url: "https://api.intyga.com".into(),
    client_id: std::env::var("INTYGA_CLIENT_ID").ok(),
    client_secret: std::env::var("INTYGA_CLIENT_SECRET").ok(),
    ..Default::default()
})?;

let params = json!({ "cluster": "prod-db-1" });

// Blocks until the human approves with their passkey / security key (or times out).
// `target` names THIS relying party. It is required: it is what stops an approval minted here from
// being replayed at a different service (DIV §3 Invariant 5, Target Isolation).
let r = client.require_approval("Delete production database", &RequireApprovalOptions {
    authorize: AuthorizeOptions {
        target: Some("prod-db-cluster-01".into()),
        action_type: Some("wipe_production".into()),
        params: Some(params.clone()),
        ..Default::default()
    },
    ..Default::default()
})?;
if r.status != ApprovalStatus::Approved {
    return Err("not authorized".into());
}

// Re-verify locally before executing. This is not optional under DIV §5: the relying party checks
// the signature itself, against a key IT resolved. `approvers` is required for exactly that reason —
// a receipt checked against its own embedded key proves only that the receipt is self-consistent.
let receipt = r.receipt.as_ref().ok_or("approved with no receipt")?;
let expected = Expected {
    target: "prod-db-cluster-01".into(),
    nonce: r.nonce.clone().ok_or("approved with no nonce")?,
    action_type: "wipe_production".into(),
    params: params.clone(),
    requester_did: None,
    approvers: trusted_approver_anchor(),
    requirement: None,
    // The expected tenant comes from this relying party's own configuration.
    tenant_id: Some(std::env::var("INTYGA_TENANT_ID")?),
    // Only consulted when the signed policy requires an enrolled approver device (DIV §4.3.2):
    // then pass your own enrolled device keys, e.g. `trust_anchor_enrolled_device_keys(&file)`.
    enrolled_device_keys: None,
};
// REQUIRED for passkey receipts (the normal flow): the approval console's exact origin and RP ID,
// from the trust-anchor file exported in the console (its `webauthn` block).
let opts = VerifyOptions {
    expected_origin: std::env::var("INTYGA_WEBAUTHN_ORIGIN").ok(),
    expected_rp_id: std::env::var("INTYGA_WEBAUTHN_RP_ID").ok(),
    ..Default::default()
};
verify_approval_receipt_with_options(receipt, &expected, &opts)?;

// Redeem it exactly once, immediately before the action runs. Same target, same params: this is
// what makes the approval single-use and re-binds it to what is about to execute.
let c = client.consume(
    r.nonce.as_deref().unwrap(),
    "prod-db-cluster-01",
    "wipe_production",
    Some(params),
)?;
if !c.ok {
    return Err("could not consume the approval".into());
}
```

`authorize` and `status` both return `expires_at`, the exact value the approver signs. It limits signing,
`consume` and offline verification alike. Pass `timeout_seconds` (seconds, 1 to 86,400; 120 on the hosted service when
omitted) if you act later than that; an AI agent's request is held to 300.

A refused redemption is an `Err(GatewayError)`. The gateway answers `409`, and `refusal` carries the
closed code from its `x-intyga-refusal` response header when there is one: `Some("already_used")`,
`Some("action_mismatch")`, `Some("withdrawn")` and the rest of `AUTHORIZATION_REFUSALS`. A code
outside that list, a repeated header or no header is `None`, and it is still a refusal. `status` is
the HTTP status and `message` (also `Display`) the full error text; the error converts into a
`String`, so `?` works in a function returning `Result<_, String>`. A custom `Transport` exposes the
header by overriding `request_with_headers`; one that implements only `request` keeps working and
always reports `None`.

If your own pre-execution check says no after the person has signed, take the approval back rather
than leaving it redeemable until it expires:

```rust
client.withdraw(&nonce, "execution_refused")?; // or "not_needed", "superseded" (WITHDRAW_REASONS)
```

A `PENDING` or `APPROVED` challenge becomes `WITHDRAWN` (`ApprovalStatus::Withdrawn`: terminal, and
not authorized), the gateway refuses any later `consume` with `withdrawn`, and the ledger records
that the requester stood down and why. It records what the requester said; it is not the approver
changing their mind. A receipt already fetched still verifies offline until its signed expiry, so a
relying party that verifies offline keeps its own used-nonce record. `withdraw` is idempotent, and a
reason outside `WITHDRAW_REASONS` is refused locally, before any request.

`Client::new` and `Client::with_transport` return an error unless `gateway_url` is `https://`; plain `http://` is accepted only for a loopback host (`localhost`, `127.0.0.0/8`, `::1`) for local development, and the built-in transport never follows redirects.

With `client_id`/`client_secret`, the client exchanges them for a bearer token and re-exchanges automatically shortly before the `expires_in` the gateway reports (and once more on a `401`), so a long-lived client or a long `require_approval` wait never outlives its token. A `token` you pass yourself is used as-is and never refreshed.

## Guard a tool callback

`ApprovalGuard` packages approval, local verification and successful single-use consumption into a
blocking callable wrapper. Register the returned callback with your tool framework. The tool
receives an owned snapshot of the approved JSON object and must use that value as its execution input.

```rust
use intyga_sdk::{ApprovalGuard, ApprovalGuardOptions, RequirementFloor};

let mut options = ApprovalGuardOptions::new(
    "prod-db-cluster-01", "db.restart", trusted_approver_anchor(),
);
options.requirement = Some(RequirementFloor { required_approvals: 1, ..Default::default() });
options.expected_origin = std::env::var("INTYGA_WEBAUTHN_ORIGIN").ok();
options.expected_rp_id = std::env::var("INTYGA_WEBAUTHN_RP_ID").ok();
options.tenant_id = std::env::var("INTYGA_TENANT_ID").ok(); // Independently trusted workspace; never read from the receipt.
options.report_dispatch = Some(600); // Optional DEWP evidence window; None disables reporting.
options.on_dispatch_error = Some(Box::new(|failure| {
    queue_dispatch_retry(&failure.nonce, 600); // Persist a retry of the report, not the tool.
}));
let mut guarded = ApprovalGuard::new(options)?.wrap(client, |args| {
    restart_database(args) // Application callback: Result<Output, ToolError>.
});
let result = guarded(serde_json::json!({"cluster": "prod-db-1"}))?;
```

Supply `trusted_approver_anchor`, `queue_dispatch_retry` and `restart_database` from your application.
Use DID trust for a quorum of distinct people. Pass `tenant_id` from your trust anchor or other
independently trusted configuration; DIV v2 receipts are refused without it, and it is never
inferred from the receipt. If the approval rule requires an enrolled approver device (DIV §4.3.2),
set `options.enrolled_device_keys = Some(trust_anchor_enrolled_device_keys(&anchor_file))` from your
own trust anchor; such receipts are refused without it. `ApprovalGuard::call(&mut client, &params, tool)` is
also available when you retain the client. A refusal returns `ApprovalGuardError` before execution;
the `Tool(E)` variant retains the callback's original error. Optional dispatch reporting runs after
success, error, or a panic under `panic=unwind`. Reporting and diagnostic failures cannot replace the
tool outcome. Reporting is best effort, not a durable outbox; process exit or `panic=abort` can prevent
it. The report window is 10–86400 seconds; retry a failed report by nonce without rerunning the tool.

This ordinary approval guard uses human or `SERVICE` credentials. It does not implement the
`AI_AGENT` v1 runtime, session and budget gate; that integration remains in the TypeScript MCP adapter.

## Offline approval (DIV §5a)

When the gateway cannot be reached, a relying party can still collect a real quorum approval out of
band: it builds the challenge itself from a gateway-signed **trust bundle** exported earlier, the
approvers review and sign it on a disconnected device, and the result is verified locally by the
ordinary verifier. Nothing written to disk can authorize a later action.

```rust
use intyga_sdk::{ApprovalStatus, AuthorizeOptions, OfflineApprovalOptions, RequireApprovalOptions};

let opts = RequireApprovalOptions {
    authorize: AuthorizeOptions {
        target: Some("prod-db-cluster-01".into()),
        // The exact action ID the trust bundle's policy is keyed on.
        action_type: Some("db.restart".into()),
        ..Default::default()
    },
    ..Default::default()
};
// Opt in at THIS call site only. Falls back only when the gateway could not be asked
// (connection failure, timeout, 5xx, five such polling failures in a row) — never on a 4xx, DENIED
// or EXPIRED, and never when a polling streak contained a 4xx.
let offline = OfflineApprovalOptions::new("/etc/myservice/intyga", "did:intyga:service:oncall", |challenge| {
    // Show challenge.envelope (DIV1:…) and challenge.verification_code to the approvers, and return
    // the SIG1:… strings they send back.
    collect_from_approvers(challenge)
});
let r = client.require_approval_with_offline("Restart the primary database", &opts, &offline)?;
match r.status {
    ApprovalStatus::Approved => { /* online approval */ }
    ApprovalStatus::OfflineApproved => { /* out-of-band approval: verified, redeemed, buffered */ }
    _ => return Err("not authorized".into()),
}

// When connectivity returns, report what happened offline.
client.reconcile_offline_approvals("/etc/myservice/intyga", None)?;
```

- **Trust bundle:** `save_trust_bundle`, `load_trust_bundle`, `verify_trust_bundle`,
  `check_trust_bundle_freshness`, `try_approver_anchor` / `try_approver_anchor_excluding`
  (`approver_anchor` / `approver_anchor_excluding` fail closed instead of erroring),
  `requirement_for_requester` (`requirement_for` refuses a four-eyes rule, which needs a requester).
- **Ceremony:** `create_offline_challenge`, `decode_challenge_envelope`, `sign_challenge_envelope`
  (the approver's side), `encode_signature_envelope` / `decode_signature_envelope`,
  `assemble_offline_receipt`.
- **Running it yourself:** `use_offline_approval`, `FileRedemptionStore` (single use),
  `pending_approvals`, `clear_pending_approval`.
- **Trust-anchor files:** `parse_trust_anchor_file(text, TrustAnchorPurpose::Online | Offline)`,
  `trust_anchor_approvers`, `trust_anchor_enrolled_device_keys` (an online anchor's optional
  `enrolledDeviceKeys`, each of which must also be pinned under an approver, for
  `Expected::enrolled_device_keys`).

A bundle rule with `requireEnrolledDevice: true` (trust bundle `v: 2`, DIV §5a.4) resolves with
`require_enrolled_device: Some(true)`, but `create_offline_challenge` refuses it: an offline signing
key is never an enrolled approver device key (DIV §5a.3).

`try_approver_anchor` requires `Some(eligible_dids)` for `BundleAnchorPurpose::OfflineIntent` and
returns `Err("offline-intent anchors require an explicit eligible DID restriction")` otherwise;
malformed signed `controllerKeys` return `Err("Malformed controller key facts")`. The legacy
`approver_anchor` returns an empty anchor in both cases. `Ordinary` retains `None` as an
intentional unrestricted anchor.

The on-disk layout (`trust-bundle.jws`, `gateway-key.jwk.json`, `.redeemed/`, `.pending/`) is shared
with the other INTYGA SDKs, so tools in different languages can use one directory.

## Execution evidence (DEWP §4.7)

After `consume`, the executing service reports that it sent the action and how long evidence may
take — `client.report_dispatched(&nonce, 600)?` — and relays statements signed by **evidence
sources**: parties independent of the service that observe the effect (a protection relay, a meter,
a measured-boot attester). The service never signs a statement itself; it does not hold the source's
key. On the source's side:

```rust
use intyga_sdk::{build_execution_evidence, sign_execution_evidence, ExecutionEvidenceInput, OfflineSigningKey};

let statement = build_execution_evidence(&ExecutionEvidenceInput {
    approval_payload: receipt.canonical_payload.clone(), // binds the statement to the approved bytes
    nonce: nonce.clone(),
    source: "did:example:relay-7".into(),
    verdict: "confirmed".into(),                          // or "contradicted"; an undecided source does not sign
    observation: observation,                             // serde_json::Map, domain-specific
    sequence: next_sequence,                              // the source's own gapless per-log counter
    sampled_at: Some(sampled_at),                         // when the measurement was taken; defaults to observed_at
    observed_at: None,                                    // defaults to now
})?;
let signature = sign_execution_evidence(&statement, &OfflineSigningKey::Pem(source_key_pem))?;
client.submit_evidence(&nonce, &statement, &signature)?;
```

`build_execution_evidence` returns the canonical bytes (RFC 8785) and refuses what a verifier would
refuse — a `sequence` of 0, a `sampled_at` later than `observed_at`, a non-portable number. The
`sequence` is what lets a verifier see a withheld statement (DEWP §4.7.2 rule 12): keep it durable,
one counter per log, incremented by exactly one per statement. The signature is ES256 (P-256, IEEE
P1363) over the statement bytes. `ApprovalResult.execution` carries the gateway's current view of a
consumed approval's evidence; the offline verdict comes from `intyga_verify::bundle::verify_evidence_bundle_with_execution`
under your own evidence-source trust, which reports what a trusted source observed, never physical truth.

On the relying party's side, that trust is its own file — never the approver trust anchor, because
an approver is not an independent observer of the action they approved. It is unsigned: adopting it
into your configuration is the act of trust. It is the same file every INTYGA SDK loads:

```json
{
  "type": "intyga-evidence-sources",
  "v": 1,
  "sources": [
    {
      "did": "did:example:relay-7",
      "label": "Relay 7, substation North",
      "publicKeys": [
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE…",
        { "key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE…", "notBefore": "2026-10-01T00:00:00.000Z", "notAfter": "2026-10-05T18:00:00.000Z" }
      ]
    }
  ]
}
```

```rust
use intyga_sdk::{evidence_policy_from_file, parse_evidence_sources_file};
use intyga_verify::execution::ExecutionOptions;

let file = parse_evidence_sources_file(&std::fs::read_to_string("evidence-sources.json")?)?;
let execution = ExecutionOptions {
    evidence_policy: Some(evidence_policy_from_file(&file)), // each did → its keys, in file order
    require_execution_confirmed: true,
    ..Default::default()
};
// intyga_verify::bundle::verify_evidence_bundle_with_execution(&bundle, &options, &execution)
```

A key is a bare base64 SPKI P-256 key, or `{ key, notBefore?, notAfter? }`: a bounded key
establishes trust only when the record's anchored time lies inside the interval (both ends
inclusive). Write the source's registration time from the console's Evidence Sources page as
`notBefore`, and as `notAfter` the earliest witness time of the first checkpoint anchored after its
revocation — not the revocation instant, which would refuse every statement anchored later — so a
statement accepted before the revocation keeps its trust and one after does not.
`parse_evidence_sources_file` refuses the whole file on the first problem — a wrong `type`,
a `v` other than the number 1, an empty `sources` or `publicKeys`, a duplicate `did`, a key outside
the standard base64 alphabet, a misspelt or extra member in a key object, a bound that is not a real
`YYYY-MM-DDTHH:mm:ss.sssZ` instant, or `notBefore` later than `notAfter` — so a typo fails at load
rather than silently trusting nothing. Other members of the file or of a source are ignored.

## Bring your own HTTP client

The client is generic over a pluggable `Transport`. `Client::new(..)` uses a built-in blocking `ureq` transport (default feature `ureq-transport`); disable it and implement `Transport` to route requests through your own async/instrumented HTTP stack:

```rust
let client = Client::with_transport(opts, MyTransport)?;
```

`Transport::request` returns `Result<HttpResponse, TransportError>`, and the error variant matters:

- **Every HTTP status — 3xx, 4xx and 5xx included — must come back as `Ok(HttpResponse)`.** Many HTTP
  libraries (ureq among them) return an error for a non-2xx by default; unwrap it into an
  `HttpResponse`. The client decides what a status means, and a 4xx must reach it as the gateway
  refusing, never as an outage.
- Return `TransportError::NoResponse` only when no HTTP response was received at all (DNS, connection
  refused, TLS failure, timeout). It is the only error that lets `require_approval_with_offline` fall
  back to an offline approval.
- Return `TransportError::UnreadableBody` when a response arrived but its body could not be read, and
  `TransportError::Other` for anything else. A plain `String` converts to `Other`, which never falls
  back — so a transport that does not classify its errors fails closed.

## Also available in
- TypeScript — [`@intyga/sdk`](https://github.com/intyga-dev/sdk)
- Python — [`sdk-python`](https://github.com/intyga-dev/sdk-python)
- Go — [`sdk-go`](https://github.com/intyga-dev/sdk-go)
- Java — [`sdk-java`](https://github.com/intyga-dev/sdk-java)

## License

Apache-2.0.
