//! Offline trust bundle (docs/DIV.md §5a.4) — the relying party's local answer to "whose signature
//! counts, and what does policy require?" A port of `packages/sdk/src/trust-bundle.ts`.
//!
//! Offline verification needs two things the network normally supplies: the approver public keys
//! (DIV Invariant 3 forbids taking them from the proof under verification) and the approval
//! REQUIREMENT. The relying party builds its own offline challenge, so if it also invented the quorum
//! it would be setting its own policy. The bundle is the offline projection of the tenant's real
//! policy, exported while the gateway was reachable, signed with the gateway's existing OIDC key and
//! verified against that key as PINNED at export time — fetching it at incident time is both
//! impossible (offline) and pointless (a fetched key is only as good as the fetch).

use std::collections::HashMap;
use std::path::Path;
use std::time::SystemTime;

use intyga_verify::{ApprovalRequirement, ApproverTrustAnchor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Number, Value};

use crate::approval_policy::{
    select_approval_rule, validate_exact_approval_policy, MAX_SAFE_INTEGER,
};
use crate::support::{
    b64_decode_lenient, b64url_decode_strict, ensure_private_dir, js_string_of, js_to_fixed_1,
    js_trim, now_ms, parse_rfc3339_ms, write_private_file,
};

/// Bundle `type` discriminator, inside the signed JWS payload.
pub const DIV_TRUST_BUNDLE_TYPE: &str = "div-trust-bundle-v1";

/// Hard ceiling on bundle age, enforced regardless of the `expiresAt` the gateway wrote. A stale
/// bundle is a stale approver set: a revoked approver stays trusted, and a tightened quorum stays
/// loose. Exactly 30 days is accepted.
pub const MAX_TRUST_BUNDLE_AGE_DAYS: i64 = 30;

const DAY_MS: i64 = 86_400_000;
const BUNDLE_FILE: &str = "trust-bundle.jws";
const KEY_FILE: &str = "gateway-key.jwk.json";
const PQ_BUNDLE_FILE: &str = "trust-bundle-pq.jws";
const PQ_KEY_FILE: &str = "gateway-pq-key.jwk.json";

/// ADR 032 / DIV §5a.4 refusal texts for the `pqSignature` co-signature. Identical in every SDK.
pub const PQ_KEY_MALFORMED_REASON: &str = "pinned gateway ML-DSA-65 key must be a public JWK with kty \"AKP\", alg \"ML-DSA-65\" and a 1952-byte pub";
pub const PQ_UNSUPPORTED_REASON: &str =
    "a gateway ML-DSA-65 key is pinned, but this runtime has no ML-DSA-65 support — refusing the bundle";
pub const PQ_SIGNATURE_MISSING_REASON: &str =
    "trust bundle has no pqSignature, but a gateway ML-DSA-65 key is pinned";
pub const PQ_SIGNATURE_MALFORMED_REASON: &str = "trust bundle pqSignature is not a compact JWS";
pub const PQ_SIGNATURE_HEADER_REASON: &str = "trust bundle pqSignature header is not a JSON object";
pub const PQ_SIGNATURE_PAYLOAD_REASON: &str =
    "trust bundle pqSignature covers a different payload than the RS256 signature";
pub const PQ_SIGNATURE_INVALID_REASON: &str =
    "trust bundle pqSignature does not verify against the pinned gateway ML-DSA-65 key";

/// One approver and every public key bound to them at export time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleApprover {
    pub did: String,
    /// base64 SPKI (raw P-256) and/or base64 COSE (WebAuthn credential) keys — all this ONE approver.
    pub public_keys: Vec<String>,
    /// base64 SPKI offline signing keys (DIV §5a.4). They count ONLY toward a `div-offline-intent` —
    /// never a delegation or an ordinary intent — so they are kept apart from `public_keys`. See
    /// [`approver_anchor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_public_keys: Option<Vec<String>>,
}

/// The tenant's decision for an action no exact rule names, covered by the bundle signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnmatchedActionPolicy {
    /// Refuse it.
    #[serde(rename = "DENY")]
    Deny,
    /// Apply the `*` baseline rule.
    #[serde(rename = "BASELINE")]
    Baseline,
}

/// The approval requirement for one action ID (or `*`), as the gateway resolved and exported it.
/// Mirrors the gateway's `TrustBundlePolicyEntry` (apps/gateway/src/approvalMatch.ts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundlePolicy {
    /// Always `"human"` in a valid bundle (DIV §4.3.2).
    pub signer_class: String,
    /// Informational only; constraints are evaluated from the complete policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_rank: Option<Number>,
    /// Informational only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection_key: Option<String>,
    /// Exact action ID, or `*` for the tenant baseline. Display text never selects a rule.
    pub action_pattern: String,
    #[serde(deserialize_with = "de_int")]
    pub required_approvals: i64,
    pub require_hardware_key: bool,
    pub allowed_aaguids: Vec<String>,
    pub requester_cannot_approve: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_signer_dids: Option<Vec<String>>,
    /// DIV §5a.4: only in a version 2 bundle, and only as `true` (`Some(true)`). A present `false`,
    /// `null` or non-boolean binds as `Some(false)`, which a valid bundle never carries. No offline
    /// challenge can be created under a rule that sets it — an offline key is not an enrolled
    /// approver device (DIV §5a.3).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value_is_true_or_malformed"
    )]
    pub require_enrolled_device: Option<bool>,
    /// ADR 032 / DIV §5a.4: only in a version 3 bundle, only as `true`, never with a hardware
    /// requirement. No offline challenge can be created under it (an offline approval cannot require
    /// a post-quantum witness). Binds like `require_enrolled_device`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_value_is_true_or_malformed"
    )]
    pub require_post_quantum: Option<bool>,
    pub require_attested_requester: bool,
    pub allowed_issuers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_group_ids: Option<Vec<String>>,
    pub escalation_approver_dids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_group_ids: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_opt_int")]
    pub escalate_after_seconds: Option<i64>,
    #[serde(default)]
    pub auto_approve_requester_did: Option<String>,
    #[serde(default, deserialize_with = "de_opt_int")]
    pub auto_approve_day_of_week: Option<i64>,
    #[serde(default)]
    pub auto_approve_window_start: Option<String>,
    #[serde(default)]
    pub auto_approve_window_end: Option<String>,
    /// Which approvers are eligible for THIS pattern. A subset of the bundle's `approvers`.
    pub approver_dids: Vec<String>,
}

impl BundlePolicy {
    /// Whether this rule demands an enrolled approver device (DIV §4.3.2). Absent is false.
    pub fn requires_enrolled_device(&self) -> bool {
        self.require_enrolled_device == Some(true)
    }

    /// Whether this rule demands a post-quantum witness (ADR 032). Absent is false.
    pub fn requires_post_quantum(&self) -> bool {
        self.require_post_quantum == Some(true)
    }
}

// A PRESENT `requireEnrolledDevice` is `true` or malformed: read as a raw value so `null` and a
// non-boolean bind as `Some(false)` instead of reading as absent or failing the parse.
fn present_value_is_true_or_malformed<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<bool>, D::Error> {
    Ok(Some(Value::deserialize(d)? == Value::Bool(true)))
}

/// WebAuthn expectations pinned by the bundle signature, never inferred from a receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleWebAuthn {
    pub origin: String,
    pub rp_id: String,
}

/// A verified trust bundle (the JWS payload).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustBundle {
    #[serde(deserialize_with = "de_int")]
    pub v: i64,
    #[serde(rename = "type")]
    pub bundle_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<BundleWebAuthn>,
    pub approvers: Vec<BundleApprover>,
    pub policy: Vec<BundlePolicy>,
    pub unmatched_action_policy: UnmatchedActionPolicy,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_controllers: Option<HashMap<String, Vec<String>>>,
    /// Signed key facts for excluded identities only (DIV §4.4.6). They never expand the eligible
    /// approver identities or their keys; see [`approver_anchor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_keys: Option<HashMap<String, Vec<String>>>,
}

/// What [`save_trust_bundle`] writes and [`load_trust_bundle`] reads: the bundle JWS plus the key it
/// must be verified against.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrustBundleFiles {
    /// Compact JWS produced by the gateway.
    pub jws: String,
    /// The gateway public key, as a JWK, PINNED when the bundle was exported.
    pub gateway_jwk: Value,
    /// Optional ML-DSA-65 co-signature (`pqSignature`, a compact JWS over the same payload; ADR 032).
    pub pq_signature: Option<String>,
    /// Optional pinned gateway ML-DSA-65 key (JWK `kty: "AKP"`). When saved, loading REQUIRES and
    /// verifies `pq_signature` in addition to RS256.
    pub gateway_pq_jwk: Option<Value>,
}

/// The post-quantum half of trust-bundle verification (ADR 032 decision 5). With
/// `gateway_pq_jwk` set the co-signature is REQUIRED and verified after RS256; without it,
/// `pq_signature` is ignored and behaviour is unchanged.
#[derive(Debug, Clone, Copy, Default)]
pub struct TrustBundlePqPin<'a> {
    /// A PINNED gateway ML-DSA-65 key (AKP JWK).
    pub gateway_pq_jwk: Option<&'a Value>,
    /// The bundle's ML-DSA-65 co-signature, when exported.
    pub pq_signature: Option<&'a str>,
}

/// What a bundle anchor will verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BundleAnchorPurpose {
    /// `publicKeys` only — what a delegation or an ordinary intent is checked against.
    #[default]
    Ordinary,
    /// Also `offlinePublicKeys` — only for verifying a `div-offline-intent` proof.
    OfflineIntent,
}

/// The requirement the bundle imposes on one action, plus who may approve it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedRequirement {
    pub requirement: ApprovalRequirement,
    pub approver_dids: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// Integers: the reference's are JavaScript numbers, so 2 and 2.0 are the same value.
// ---------------------------------------------------------------------------------------------

fn number_to_i64(n: &Number) -> Option<i64> {
    n.as_i64().or_else(|| {
        n.as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() <= MAX_SAFE_INTEGER as f64)
            .map(|f| f as i64)
    })
}

/// `Number.isSafeInteger` over a JSON value.
fn safe_integer(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => {
            number_to_i64(n).filter(|n| n.unsigned_abs() <= MAX_SAFE_INTEGER.unsigned_abs())
        }
        _ => None,
    }
}

fn de_int<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    let n = Number::deserialize(d)?;
    number_to_i64(&n).ok_or_else(|| serde::de::Error::custom("expected an integer"))
}

fn de_opt_int<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Option::<Number>::deserialize(d)?
        .map(|n| number_to_i64(&n).ok_or_else(|| serde::de::Error::custom("expected an integer")))
        .transpose()
}

/// Blank under JavaScript's `String.prototype.trim` (see `support::js_trim`).
fn js_blank(s: &str) -> bool {
    js_trim(s).is_empty()
}

// ---------------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------------

fn pinned_rsa_key(jwk: &Value) -> Result<rsa::RsaPublicKey, String> {
    let obj = jwk.as_object().ok_or("the JWK is not a JSON object")?;
    if obj.get("kty").and_then(Value::as_str) != Some("RSA") {
        return Err("the JWK is not an RSA key (kty must be \"RSA\")".into());
    }
    let part = |name: &str| -> Result<rsa::BigUint, String> {
        let text = obj
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the JWK has no \"{name}\""))?;
        let bytes = b64_decode_lenient(text)
            .ok_or_else(|| format!("the JWK \"{name}\" is not base64url"))?;
        Ok(rsa::BigUint::from_bytes_be(&bytes))
    };
    // Up to 16384 bits: the crate's default 4096-bit ceiling would refuse a larger gateway key.
    rsa::RsaPublicKey::new_with_max_size(part("n")?, part("e")?, 16_384).map_err(|e| e.to_string())
}

fn rs256_verifies(key: rsa::RsaPublicKey, signing_input: &[u8], signature: &[u8]) -> bool {
    use rsa::signature::Verifier;
    let Ok(signature) = rsa::pkcs1v15::Signature::try_from(signature) else {
        return false;
    };
    rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
        .verify(signing_input, &signature)
        .is_ok()
}

/// The pinned AKP JWK as the raw 1952-byte ML-DSA-65 public key, or `None` when it is not exactly
/// that shape: `kty` "AKP", `alg` "ML-DSA-65", `pub` unpadded base64url of 1952 bytes, and no `priv`
/// (a private key in the pinned file is a provisioning error, never a key to verify with).
fn pq_key_from_jwk(jwk: &Value) -> Option<Vec<u8>> {
    let k = jwk.as_object()?;
    if k.get("kty").and_then(Value::as_str) != Some("AKP")
        || k.get("alg").and_then(Value::as_str) != Some("ML-DSA-65")
        || k.contains_key("priv")
    {
        return None;
    }
    let public = k.get("pub")?.as_str()?;
    if public.is_empty()
        || !public
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return None;
    }
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(public)
        .ok()?;
    (raw.len() == intyga_verify::dual::ML_DSA_65_PUBLIC_KEY_LENGTH
        && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw) == public)
        .then_some(raw)
}

/// DIV §5a.4 / ADR 032 decision 5: the ML-DSA-65 co-signature, checked only after RS256 verified.
/// Header `alg` exactly `ML-DSA-65` (`kid` informational, never selects a key); payload segment
/// byte-identical to the RS256 JWS's; pure ML-DSA-65, empty context, over the co-signature's own JWS
/// signing input (RFC 9964). The reference's order: support, key, presence, compact form, header,
/// alg, payload, signature.
fn pq_signature_problem(
    pq_signature: Option<&str>,
    gateway_pq_jwk: &Value,
    payload_b64: &str,
) -> Option<String> {
    if !intyga_verify::dual::ml_dsa_supported() {
        return Some(PQ_UNSUPPORTED_REASON.into());
    }
    let Some(key) = pq_key_from_jwk(gateway_pq_jwk) else {
        return Some(PQ_KEY_MALFORMED_REASON.into());
    };
    let Some(pq_signature) = pq_signature.filter(|s| !s.is_empty()) else {
        return Some(PQ_SIGNATURE_MISSING_REASON.into());
    };
    let parts: Vec<&str> = js_trim(pq_signature).split('.').collect();
    let [header_b64, pq_payload_b64, sig_b64] = parts[..] else {
        return Some(PQ_SIGNATURE_MALFORMED_REASON.into());
    };
    let header: Option<Value> = b64url_decode_strict(header_b64)
        .and_then(|b| serde_json::from_str(&String::from_utf8_lossy(&b)).ok());
    let Some(header) = header.as_ref().and_then(Value::as_object) else {
        return Some(PQ_SIGNATURE_HEADER_REASON.into());
    };
    match header.get("alg") {
        Some(Value::String(alg)) if alg == "ML-DSA-65" => {}
        Some(Value::String(alg)) => {
            return Some(format!(
                "trust bundle pqSignature alg must be ML-DSA-65, got {alg}"
            ))
        }
        _ => return Some("trust bundle pqSignature alg must be ML-DSA-65, got (none)".into()),
    }
    if pq_payload_b64 != payload_b64 {
        return Some(PQ_SIGNATURE_PAYLOAD_REASON.into());
    }
    let signing_input = format!("{header_b64}.{pq_payload_b64}");
    let verified = b64url_decode_strict(sig_b64).is_some_and(|signature| {
        intyga_verify::dual::verify_ml_dsa_65(&key, signing_input.as_bytes(), &signature)
    });
    (!verified).then(|| PQ_SIGNATURE_INVALID_REASON.into())
}

fn non_empty_strings(v: Option<&Value>) -> bool {
    v.and_then(Value::as_array)
        .is_some_and(|a| a.iter().all(|s| s.as_str().is_some_and(|s| !s.is_empty())))
}

fn valid_bundle_approver(a: &Value) -> bool {
    let Some(a) = a.as_object() else { return false };
    a.get("did")
        .and_then(Value::as_str)
        .is_some_and(|d| !d.is_empty())
        && a.get("publicKeys")
            .and_then(Value::as_array)
            .is_some_and(|k| !k.is_empty())
        && non_empty_strings(a.get("publicKeys"))
        // Optional, but when present (even as null) it must be a list of non-empty strings.
        && (a.get("offlinePublicKeys").is_none() || non_empty_strings(a.get("offlinePublicKeys")))
}

/// `validBundlePolicy` over the raw payload: a complete policy entry of bundle version `version`.
/// Raw rather than typed because absent and `null` differ here — every nullable field must be
/// PRESENT.
fn valid_bundle_policy_value(value: &Value, version: Option<f64>) -> bool {
    let Some(p) = value.as_object() else {
        return false;
    };
    if p.get("signerClass").and_then(Value::as_str) != Some("human") {
        return false;
    }
    // DIV §5a.4: versions 2 and 3 admit `requireEnrolledDevice: true` and nothing else under that
    // key; a version 1 bundle never carries it, so an older reader cannot meet it read as weaker.
    if p.get("requireEnrolledDevice").is_some_and(|device| {
        !matches!(version, Some(v) if v == 2.0 || v == 3.0) || device != &Value::Bool(true)
    }) {
        return false;
    }
    // ADR 032: version 3 only, only `true`, and never with a hardware requirement no dual witness
    // meets.
    if p.get("requirePostQuantum").is_some_and(|pq| {
        version != Some(3.0)
            || pq != &Value::Bool(true)
            || p.get("requireHardwareKey") == Some(&Value::Bool(true))
            || p.get("allowedAaguids")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
    }) {
        return false;
    }
    if !p
        .get("actionPattern")
        .and_then(Value::as_str)
        .is_some_and(|s| !js_blank(s))
        || !p
            .get("requiredApprovals")
            .and_then(safe_integer)
            .is_some_and(|n| n >= 1)
    {
        return false;
    }
    for field in [
        "requireHardwareKey",
        "requesterCannotApprove",
        "requireAttestedRequester",
    ] {
        if !p.get(field).is_some_and(Value::is_boolean) {
            return false;
        }
    }
    if let Some(excluded) = p.get("excludedSignerDids") {
        let Some(values) = excluded.as_array() else {
            return false;
        };
        // A set: a repeated DID is accepted, as in the reference, and deduplicated when signed.
        if values.iter().any(|value| {
            let Some(did) = value.as_str() else {
                return true;
            };
            !valid_bundle_did(did)
        }) {
            return false;
        }
    }
    for field in [
        "approverDids",
        "allowedAaguids",
        "allowedIssuers",
        "escalationApproverDids",
    ] {
        if !non_empty_strings(p.get(field)) {
            return false;
        }
    }
    match p.get("escalateAfterSeconds") {
        Some(Value::Null) => {}
        Some(v) if safe_integer(v).is_some_and(|n| n >= 1) => {}
        _ => return false,
    }
    for field in [
        "autoApproveRequesterDid",
        "autoApproveWindowStart",
        "autoApproveWindowEnd",
    ] {
        if !matches!(p.get(field), Some(Value::Null) | Some(Value::String(_))) {
            return false;
        }
    }
    match p.get("autoApproveDayOfWeek") {
        Some(Value::Null) => true,
        Some(v) => safe_integer(v).is_some_and(|d| (0..=6).contains(&d)),
        None => false,
    }
}

/// The typed counterpart of [`valid_bundle_policy_value`], for a bundle built in code.
fn valid_bundle_policy(p: &BundlePolicy, version: i64) -> bool {
    let strings_ok = |v: &[String]| v.iter().all(|s| !s.is_empty());
    p.signer_class == "human"
        && p.require_enrolled_device
            .is_none_or(|device| (version == 2 || version == 3) && device)
        && p.require_post_quantum.is_none_or(|pq| {
            version == 3 && pq && !p.require_hardware_key && p.allowed_aaguids.is_empty()
        })
        && !js_blank(&p.action_pattern)
        && (1..=MAX_SAFE_INTEGER).contains(&p.required_approvals)
        && strings_ok(&p.approver_dids)
        && strings_ok(&p.allowed_aaguids)
        && strings_ok(&p.allowed_issuers)
        && strings_ok(&p.escalation_approver_dids)
        && p.excluded_signer_dids
            .as_ref()
            .is_none_or(|values| values.iter().all(|did| valid_bundle_did(did)))
        && p.escalate_after_seconds
            .is_none_or(|n| (1..=MAX_SAFE_INTEGER).contains(&n))
        && p.auto_approve_day_of_week
            .is_none_or(|d| (0..=6).contains(&d))
}

pub(crate) fn valid_bundle_did(value: &str) -> bool {
    value.len() <= 4096
        && value.starts_with("did:")
        && value.len() > 4
        && !value.chars().any(|ch| ch <= '\u{20}' || ch == '\u{7f}')
}

/// `controllerKeys`: valid DIDs, each mapped to non-empty key strings.
fn valid_controller_keys(facts: &HashMap<String, Vec<String>>) -> bool {
    facts
        .iter()
        .all(|(did, keys)| valid_bundle_did(did) && keys.iter().all(|key| !key.is_empty()))
}

/// `validRequesterControllers` over the raw payload: an object mapping valid DIDs to DID lists.
fn valid_requester_controllers_value(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        map.iter().all(|(did, controllers)| {
            valid_bundle_did(did)
                && controllers.as_array().is_some_and(|list| {
                    list.iter()
                        .all(|c| c.as_str().is_some_and(valid_bundle_did))
                })
        })
    })
}

/// `validControllerKeys` over the raw payload: an object mapping valid DIDs to non-empty key strings.
fn valid_controller_keys_value(value: &Value) -> bool {
    value.as_object().is_some_and(|map| {
        map.iter().all(|(did, keys)| {
            valid_bundle_did(did)
                && keys.as_array().is_some_and(|list| {
                    list.iter()
                        .all(|k| k.as_str().is_some_and(|k| !k.is_empty()))
                })
        })
    })
}

/// Verify a compact JWS bundle against a PINNED gateway key, and its freshness at `as_of` (default:
/// now). Returns the bundle, or the reason it is refused — the reference's reason, checked in the
/// reference's order (docs/OFFLINE-APPROVAL-SDK.md, "Trust bundle"), so a bundle with several faults
/// reports the same first one in every port.
///
/// Only RS256 is accepted, and the `alg` header is checked against that fixed expectation rather than
/// used to select an algorithm: trusting the token's own `alg` is the classic JWS confusion bug —
/// `none` would skip verification, and an HMAC alg would verify a MAC keyed with the public key.
pub fn verify_trust_bundle(
    jws: &str,
    gateway_jwk: &Value,
    as_of: Option<SystemTime>,
) -> Result<TrustBundle, String> {
    verify_trust_bundle_with_pq(jws, gateway_jwk, as_of, TrustBundlePqPin::default())
}

/// [`verify_trust_bundle`] with the ADR 032 ML-DSA-65 co-signature: when `pq.gateway_pq_jwk` is
/// set, `pq.pq_signature` is required and verified right after RS256, before the payload is read.
pub fn verify_trust_bundle_with_pq(
    jws: &str,
    gateway_jwk: &Value,
    as_of: Option<SystemTime>,
    pq: TrustBundlePqPin<'_>,
) -> Result<TrustBundle, String> {
    let parts: Vec<&str> = jws.split('.').collect();
    let [header_b64, payload_b64, sig_b64] = parts[..] else {
        return Err("trust bundle is not a compact JWS".into());
    };

    let header: Value = b64url_decode_strict(header_b64)
        .and_then(|b| serde_json::from_str(&String::from_utf8_lossy(&b)).ok())
        .ok_or("trust bundle header is not JSON")?;
    let Some(header) = header.as_object() else {
        return Err("invalid trust bundle header".into());
    };
    match header.get("alg") {
        Some(Value::String(alg)) if alg == "RS256" => {}
        // `${header.alg ?? "(none)"}`: absent or null reads (none); anything else as JS prints it.
        None | Some(Value::Null) => return Err("trust bundle alg must be RS256, got (none)".into()),
        Some(other) => {
            return Err(format!(
                "trust bundle alg must be RS256, got {}",
                js_string_of(other)
            ))
        }
    }

    // RS256 means an RSA key. A pinned EC key would otherwise get ECDSA verification under an RS256
    // header — the key choice deciding the algorithm, which is the confusion the alg check exists for.
    if gateway_jwk.get("kty").and_then(Value::as_str) != Some("RSA") {
        return Err("pinned gateway key must be an RSA JWK".into());
    }
    let key = pinned_rsa_key(gateway_jwk)
        .map_err(|why| format!("pinned gateway key is unusable: {why}"))?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let verified = b64url_decode_strict(sig_b64)
        .is_some_and(|signature| rs256_verifies(key, signing_input.as_bytes(), &signature));
    if !verified {
        return Err("trust bundle signature does not verify against the pinned gateway key".into());
    }
    // ADR 032: with a pinned ML-DSA-65 key the co-signature is required, after RS256 has passed.
    if let Some(pq_jwk) = pq.gateway_pq_jwk {
        if let Some(problem) = pq_signature_problem(pq.pq_signature, pq_jwk, payload_b64) {
            return Err(problem);
        }
    }

    let payload: Value = b64url_decode_strict(payload_b64)
        .and_then(|b| serde_json::from_str(&String::from_utf8_lossy(&b)).ok())
        .ok_or("trust bundle payload is not JSON")?;
    let Some(raw) = payload.as_object() else {
        return Err("invalid trust bundle payload".into());
    };
    // DIV §5a.4: version 2 exists only to carry requireEnrolledDevice and version 3 only to carry
    // requirePostQuantum, so a version 2 bundle with no device entry (or with a post-quantum entry)
    // and a version 3 bundle with no post-quantum entry are unsupported versions — one policy has one
    // form, and the refusal (and its order) stays exactly what a version 1 reader reports for any
    // unknown one.
    let version = raw.get("v").and_then(Value::as_f64);
    let any_rule = |field: &str| {
        raw.get("policy")
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| rule.get(field) == Some(&Value::Bool(true)))
            })
    };
    let device_rule = any_rule("requireEnrolledDevice");
    let pq_rule = any_rule("requirePostQuantum");
    if raw.get("type").and_then(Value::as_str) != Some(DIV_TRUST_BUNDLE_TYPE)
        || (version != Some(1.0)
            && !(version == Some(2.0) && device_rule && !pq_rule)
            && !(version == Some(3.0) && pq_rule))
    {
        return Err("unsupported trust bundle type or version".into());
    }
    if !raw
        .get("tenantId")
        .and_then(Value::as_str)
        .is_some_and(|tenant| !tenant.is_empty())
    {
        return Err("trust bundle tenantId must be a non-empty string".into());
    }
    if let Some(pins) = raw.get("webauthn") {
        if !["origin", "rpId"].iter().all(|k| {
            pins.get(k)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        }) {
            return Err("invalid trust bundle WebAuthn expectations".into());
        }
    }
    if !matches!(
        raw.get("unmatchedActionPolicy").and_then(Value::as_str),
        Some("DENY" | "BASELINE")
    ) {
        return Err("trust bundle has no valid unmatched-action decision".into());
    }
    let approvers = raw
        .get("approvers")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or("trust bundle names no approvers")?;
    if !approvers.iter().all(valid_bundle_approver) {
        return Err("invalid bundle approver keys".into());
    }
    // A key listed as both ordinary and offline-only would undo the split the second list exists for.
    // Compared by alias identity (ADR 032): a dual key and its P-256 component, or two dual keys
    // sharing one, are the same key here, as are two encodings of one P-256 key.
    let ordinary: Vec<Vec<u8>> = approvers
        .iter()
        .filter_map(|a| a.get("publicKeys").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_str)
        .map(intyga_verify::signing_key_alias_identity)
        .collect();
    if approvers.iter().any(|a| {
        a.get("offlinePublicKeys")
            .and_then(Value::as_array)
            .is_some_and(|keys| {
                keys.iter()
                    .filter_map(Value::as_str)
                    .any(|k| ordinary.contains(&intyga_verify::signing_key_alias_identity(k)))
            })
    }) {
        return Err("trust bundle lists an offline signing key as an ordinary key".into());
    }
    // Present means well-formed, as in the reference: an explicit null is not "absent".
    if raw
        .get("controllerKeys")
        .is_some_and(|facts| !valid_controller_keys_value(facts))
    {
        return Err("trust bundle carries malformed controller key facts".into());
    }
    if raw
        .get("requesterControllers")
        .is_some_and(|mapping| !valid_requester_controllers_value(mapping))
    {
        return Err("trust bundle carries malformed requester controllers".into());
    }
    let policy_ok = raw
        .get("policy")
        .and_then(Value::as_array)
        .is_some_and(|p| {
            p.iter()
                .all(|entry| valid_bundle_policy_value(entry, version))
        });
    let policy: Vec<BundlePolicy> = policy_ok
        .then(|| serde_json::from_value(raw["policy"].clone()).ok())
        .flatten()
        .ok_or("trust bundle carries invalid or incomplete policy")?;
    if let Err(conflict) = validate_exact_approval_policy(&policy) {
        return Err(format!(
            "trust bundle has invalid exact-action policy: {}",
            conflict.fields.join(", ")
        ));
    }
    if raw.get("unmatchedActionPolicy").and_then(Value::as_str) == Some("BASELINE")
        && !policy.iter().any(|r| r.action_pattern == "*")
    {
        return Err("trust bundle has no baseline for unknown actions".into());
    }
    // Freshness over the raw strings: a non-string timestamp is an unreadable one, as in the reference.
    freshness_problem(
        raw.get("issuedAt").and_then(Value::as_str),
        raw.get("expiresAt").and_then(Value::as_str),
        as_of,
    )?;
    serde_json::from_value(payload.clone())
        .map_err(|e| format!("trust bundle payload does not have the expected shape: {e}"))
}

fn freshness_problem(
    issued_at: Option<&str>,
    expires_at: Option<&str>,
    as_of: Option<SystemTime>,
) -> Result<(), String> {
    let now = now_ms(as_of);
    let expiry = expires_at
        .and_then(parse_rfc3339_ms)
        .ok_or("trust bundle expiresAt is not a valid RFC3339 timestamp")?;
    if now > expiry {
        return Err(format!(
            "trust bundle expired at {} — export a fresh one",
            expires_at.unwrap_or_default()
        ));
    }
    let issued = issued_at
        .and_then(parse_rfc3339_ms)
        .ok_or("trust bundle issuedAt is not a valid RFC3339 timestamp")?;
    let age_ms = now - issued;
    if age_ms > MAX_TRUST_BUNDLE_AGE_DAYS * DAY_MS {
        return Err(format!(
            "trust bundle is {} days old, over the {MAX_TRUST_BUNDLE_AGE_DAYS}-day maximum — export a fresh one",
            js_to_fixed_1(age_ms as f64 / DAY_MS as f64)
        ));
    }
    Ok(())
}

/// Recheck a verified bundle's freshness — after an out-of-band signing ceremony, for instance —
/// without touching its trust keys.
///
/// Two independent checks. The gateway's own `expiresAt` can be generous, so the local 30-day age cap
/// is what actually bounds drift: a relying party must not run for a year on a bundle just because
/// whoever exported it chose a long expiry.
pub fn check_trust_bundle_freshness(
    bundle: &TrustBundle,
    as_of: Option<SystemTime>,
) -> Result<(), String> {
    freshness_problem(Some(&bundle.issued_at), Some(&bundle.expires_at), as_of)
}

/// Write a bundle and its pinned verification key into `dir` (`trust-bundle.jws`,
/// `gateway-key.jwk.json`; directory `0700`, files `0600`), for use during a later outage.
pub fn save_trust_bundle(dir: impl AsRef<Path>, files: &TrustBundleFiles) -> Result<(), String> {
    let dir = dir.as_ref();
    ensure_private_dir(dir)?;
    write_private_file(&dir.join(BUNDLE_FILE), files.jws.as_bytes())?;
    let jwk = serde_json::to_string_pretty(&files.gateway_jwk).map_err(|e| e.to_string())?;
    write_private_file(&dir.join(KEY_FILE), format!("{jwk}\n").as_bytes())?;
    if let Some(pq_signature) = &files.pq_signature {
        write_private_file(&dir.join(PQ_BUNDLE_FILE), pq_signature.as_bytes())?;
    }
    if let Some(pq_jwk) = &files.gateway_pq_jwk {
        let pq_jwk = serde_json::to_string_pretty(pq_jwk).map_err(|e| e.to_string())?;
        write_private_file(&dir.join(PQ_KEY_FILE), format!("{pq_jwk}\n").as_bytes())?;
    }
    Ok(())
}

/// Load and verify the bundle in `dir`.
///
/// Fails closed and LOUDLY: there is deliberately no "continue without a bundle" path, because the
/// fallback would be an unverified approver set — the one thing DIV Invariant 3 forbids.
pub fn load_trust_bundle(
    dir: impl AsRef<Path>,
    as_of: Option<SystemTime>,
) -> Result<TrustBundle, String> {
    let dir = dir.as_ref();
    // ADR 032: a pinned ML-DSA-65 key file makes the co-signature mandatory; the co-signature file
    // alone (no pinned key) is ignored.
    let pq_key_path = dir.join(PQ_KEY_FILE);
    let mut gateway_pq_jwk: Option<Value> = None;
    let mut pq_signature: Option<String> = None;
    if pq_key_path.exists() {
        gateway_pq_jwk = Some(
            std::fs::read_to_string(&pq_key_path)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok())
                .ok_or(PQ_KEY_MALFORMED_REASON)?,
        );
        pq_signature = std::fs::read_to_string(dir.join(PQ_BUNDLE_FILE))
            .ok()
            .map(|text| js_trim(&text).to_string());
    }
    let bundle_path = dir.join(BUNDLE_FILE);
    let key_path = dir.join(KEY_FILE);
    let jws = std::fs::read_to_string(&bundle_path).map_err(|_| {
        format!(
            "no trust bundle at {} — export one with `intyga trust-bundle export` while the gateway is reachable",
            bundle_path.display()
        )
    })?;
    let jwk: Value = std::fs::read_to_string(&key_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .ok_or_else(|| format!("no pinned gateway key at {}", key_path.display()))?;
    verify_trust_bundle_with_pq(
        js_trim(&jws),
        &jwk,
        as_of,
        TrustBundlePqPin {
            gateway_pq_jwk: gateway_pq_jwk.as_ref(),
            pq_signature: pq_signature.as_deref(),
        },
    )
}

/// Why [`try_approver_anchor`] / [`try_approver_anchor_excluding`] refused to build an anchor.
pub const OFFLINE_INTENT_ANCHOR_UNRESTRICTED: &str =
    "offline-intent anchors require an explicit eligible DID restriction";
/// The refusal for a bundle whose signed `controllerKeys` are malformed (DIV §5a.4).
pub const MALFORMED_CONTROLLER_KEY_FACTS: &str = "Malformed controller key facts";

/// Build a DID-mode trust anchor from the bundle, failing CLOSED: on any refusal (see
/// [`try_approver_anchor`]) it returns an empty anchor that trusts nobody, so the refusal surfaces
/// later as an unverifiable receipt. Prefer [`try_approver_anchor`], which reports the refusal.
///
/// DID mode, and that is load-bearing: quorum must count distinct APPROVERS, and a delegation names
/// identities. Flattening every key into one allowlist would let one approver holding a software key
/// and two passkeys satisfy a 3-of-N quorum alone.
pub fn approver_anchor(
    bundle: &TrustBundle,
    limit_to_dids: Option<&[String]>,
    purpose: BundleAnchorPurpose,
) -> ApproverTrustAnchor {
    approver_anchor_excluding(bundle, limit_to_dids, purpose, &[])
}

/// [`approver_anchor`] with `excluded_dids`; fails CLOSED with an empty anchor on any refusal.
/// Prefer [`try_approver_anchor_excluding`], which reports the refusal.
pub fn approver_anchor_excluding(
    bundle: &TrustBundle,
    limit_to_dids: Option<&[String]>,
    purpose: BundleAnchorPurpose,
    excluded_dids: &[String],
) -> ApproverTrustAnchor {
    try_approver_anchor_excluding(bundle, limit_to_dids, purpose, excluded_dids).unwrap_or_else(
        |_| ApproverTrustAnchor::DidsMultiKey {
            dids: Vec::new(),
            resolve: Box::new(|_| Vec::new()),
        },
    )
}

/// Build a DID-mode trust anchor from the bundle — the reference's `approverAnchor`, refusals
/// included.
///
/// `limit_to_dids` narrows the eligible set (never widens it). [`BundleAnchorPurpose::OfflineIntent`]
/// requires an explicit restriction and otherwise refuses with
/// [`OFFLINE_INTENT_ANCHOR_UNRESTRICTED`]: admitting every offline key in a tenant bundle would let
/// an ineligible approver satisfy this action's quorum. Malformed signed `controllerKeys` refuse with
/// [`MALFORMED_CONTROLLER_KEY_FACTS`].
///
/// The resolver knows the keys of EVERY bundle approver, so the verifier can refuse an eligible DID
/// signing under another approver's key. Eligibility remains `dids`.
pub fn try_approver_anchor(
    bundle: &TrustBundle,
    limit_to_dids: Option<&[String]>,
    purpose: BundleAnchorPurpose,
) -> Result<ApproverTrustAnchor, String> {
    try_approver_anchor_excluding(bundle, limit_to_dids, purpose, &[])
}

/// [`try_approver_anchor`], with `excluded_dids` additionally receiving their signed
/// `controllerKeys` facts, so the verifier can refuse an eligible DID signing under an excluded
/// identity's key (DIV §4.4.6). Facts for any other DID are never merged, and never add a DID to
/// the eligible set.
pub fn try_approver_anchor_excluding(
    bundle: &TrustBundle,
    limit_to_dids: Option<&[String]>,
    purpose: BundleAnchorPurpose,
    excluded_dids: &[String],
) -> Result<ApproverTrustAnchor, String> {
    if purpose == BundleAnchorPurpose::OfflineIntent && limit_to_dids.is_none() {
        return Err(OFFLINE_INTENT_ANCHOR_UNRESTRICTED.into());
    }
    let mut dids: Vec<String> = Vec::new();
    let mut by_did: HashMap<String, Vec<String>> = HashMap::new();
    for approver in &bundle.approvers {
        let mut keys = approver.public_keys.clone();
        if purpose == BundleAnchorPurpose::OfflineIntent {
            keys.extend(approver.offline_public_keys.iter().flatten().cloned());
        }
        // A Map keyed by DID, as in the reference: first position, last value.
        if limit_to_dids.is_none_or(|limit| limit.contains(&approver.did))
            && !dids.contains(&approver.did)
        {
            dids.push(approver.did.clone());
        }
        by_did.insert(approver.did.clone(), keys);
    }
    if let Some(facts) = &bundle.controller_keys {
        if !valid_controller_keys(facts) {
            return Err(MALFORMED_CONTROLLER_KEY_FACTS.into());
        }
        for did in excluded_dids {
            let Some(extra) = facts.get(did) else {
                continue;
            };
            // `new Set([...existing, ...facts])` in the reference: de-duplicated, existing first.
            let keys = by_did.entry(did.clone()).or_default();
            let mut merged: Vec<String> = Vec::with_capacity(keys.len() + extra.len());
            for key in keys.iter().chain(extra) {
                if !merged.contains(key) {
                    merged.push(key.clone());
                }
            }
            *keys = merged;
        }
    }
    Ok(ApproverTrustAnchor::DidsMultiKey {
        dids,
        resolve: Box::new(move |did| by_did.get(did).cloned().unwrap_or_default()),
    })
}

/// Resolve the requirement for an action from the bundle's policy projection, with no requester.
///
/// Exact-ID selection (see [`crate::approval_policy`]): the exact rule, else the `*` rule only under
/// `BASELINE`. `None` — a refusal — when the bundle or any rule is malformed, the policy conflicts,
/// the action is unmatched, the rule has fewer distinct approvers than its quorum, or it uses a
/// control an offline ceremony cannot reproduce (`requireAttestedRequester`, `allowedIssuers`,
/// escalation, an auto-approve requester). A rule with `requesterCannotApprove` also returns `None`
/// here: its requirement is incomplete without the requester's signed controllers (DIV §5a.4), so use
/// [`requirement_for_requester`].
pub fn requirement_for(
    bundle: &TrustBundle,
    action_type: &str,
    display: &str,
) -> Option<ResolvedRequirement> {
    let resolved = select_requirement(bundle, action_type, display)?;
    if resolved.requirement.requester_cannot_approve {
        return None;
    }
    Some(resolved)
}

/// The reference's `requirementFor(bundle, actionType, display, requesterDid?)` in one call:
/// `None` for the requester means [`requirement_for`].
pub fn requirement_for_optional_requester(
    bundle: &TrustBundle,
    action_type: &str,
    display: &str,
    requester_did: Option<&str>,
) -> Option<ResolvedRequirement> {
    match requester_did {
        Some(did) => requirement_for_requester(bundle, action_type, display, did),
        None => requirement_for(bundle, action_type, display),
    }
}

fn select_requirement(
    bundle: &TrustBundle,
    action_type: &str,
    display: &str,
) -> Option<ResolvedRequirement> {
    if !(bundle.v == 1 || bundle.v == 2 || bundle.v == 3)
        || bundle.bundle_type != DIV_TRUST_BUNDLE_TYPE
        || !bundle
            .policy
            .iter()
            .all(|entry| valid_bundle_policy(entry, bundle.v))
    {
        return None;
    }
    let winner = select_approval_rule(
        &bundle.policy,
        action_type,
        display,
        bundle.unmatched_action_policy,
    )
    .ok()??;
    let mut distinct: Vec<&String> = Vec::new();
    for did in &winner.approver_dids {
        if !distinct.contains(&did) {
            distinct.push(did);
        }
    }
    // These online-only conditions cannot be reconstructed by an offline ceremony.
    if (distinct.len() as i64) < winner.required_approvals
        || winner.require_attested_requester
        || !winner.allowed_issuers.is_empty()
        || winner.escalate_after_seconds.is_some_and(|n| n != 0)
        || winner
            .auto_approve_requester_did
            .as_deref()
            .is_some_and(|d| !d.is_empty())
    {
        return None;
    }
    Some(ResolvedRequirement {
        requirement: ApprovalRequirement {
            required_approvals: u32::try_from(winner.required_approvals.max(1)).ok()?,
            require_hardware_key: winner.require_hardware_key,
            allowed_aaguids: winner.allowed_aaguids.clone(),
            requester_cannot_approve: winner.requester_cannot_approve,
            signer_class: "human".into(),
            // Sorted and deduplicated, as in the reference: the SET is the policy.
            excluded_signer_dids: winner.excluded_signer_dids.as_ref().map(|dids| {
                let mut dids = dids.clone();
                dids.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                dids.dedup();
                dids
            }),
            // Carried, never dropped: the offline ceremony refuses it explicitly (DIV §5a.3 step 4)
            // and a relying party's step-3d floor built from this requirement keeps demanding it.
            require_enrolled_device: winner.requires_enrolled_device().then_some(true),
            require_post_quantum: winner.requires_post_quantum().then_some(true),
        },
        approver_dids: winner.approver_dids.clone(),
    })
}

/// Resolve policy for a concrete requester, binding the bundle's controller snapshot whenever the
/// selected rule requires independent approval: `None` when that rule's requester has no signed
/// `requesterControllers` entry, or the map is malformed (DIV §5a.4 — no requester-only fallback).
pub fn requirement_for_requester(
    bundle: &TrustBundle,
    action_type: &str,
    display: &str,
    requester_did: &str,
) -> Option<ResolvedRequirement> {
    let mut resolved = select_requirement(bundle, action_type, display)?;
    if resolved.requirement.requester_cannot_approve {
        let mapping = bundle.requester_controllers.as_ref()?;
        if mapping.iter().any(|(requester, controllers)| {
            !valid_bundle_did(requester) || controllers.iter().any(|did| !valid_bundle_did(did))
        }) {
            return None;
        }
        let controllers = mapping.get(requester_did)?;
        let mut excluded = resolved
            .requirement
            .excluded_signer_dids
            .clone()
            .unwrap_or_default();
        excluded.extend(controllers.iter().cloned());
        excluded.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        excluded.dedup();
        resolved.requirement.excluded_signer_dids = Some(excluded);
    }
    Some(resolved)
}

#[cfg(test)]
mod tenant_binding_tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;
    use sha2::Sha256;

    fn unsigned_base64url(bytes: &[u8]) -> String {
        let bytes = bytes.strip_prefix(&[0]).unwrap_or(bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn jws(payload: &Value, key: &RsaPrivateKey) -> (String, Value) {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{header}.{payload}");
        let signature: rsa::pkcs1v15::Signature =
            SigningKey::<Sha256>::new(key.clone()).sign(signing_input.as_bytes());
        let token = format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        );
        let public = key.to_public_key();
        let jwk = serde_json::json!({
            "kty": "RSA",
            "n": unsigned_base64url(&public.n().to_bytes_be()),
            "e": unsigned_base64url(&public.e().to_bytes_be()),
        });
        (token, jwk)
    }

    #[test]
    fn signed_bundle_requires_nonempty_tenant() {
        let source: Value = serde_json::from_str(include_str!(
            "../vectors/offline-approval-vectors.json"
        ))
        .unwrap();
        let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap();
        for tenant in [None, Some("")] {
            let mut payload = source["bundle"].clone();
            let object = payload.as_object_mut().unwrap();
            match tenant {
                None => {
                    object.remove("tenantId");
                }
                Some(value) => {
                    object.insert("tenantId".into(), Value::String(value.into()));
                }
            }
            let (token, jwk) = jws(&payload, &key);
            let error = verify_trust_bundle(&token, &jwk, None).unwrap_err();
            assert!(
                error.contains("tenantId must be a non-empty string"),
                "{error}"
            );
        }
    }
}
