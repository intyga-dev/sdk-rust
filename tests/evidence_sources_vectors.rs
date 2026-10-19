//! The evidence-source trust file against the shared cases every loader must agree on
//! (`executionEvidence.trustFiles` in packages/mcp-schemas/vectors/verifier-parity-vectors.json,
//! docs/API.md §2e), and a round trip: a loaded policy, handed to intyga-verify, trusts a statement
//! this SDK built and signed.

use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use intyga_sdk::{
    build_execution_evidence, evidence_policy_from_file, parse_evidence_sources_file,
    parse_timestamp, sign_execution_evidence, ExecutionEvidenceInput, ExecutionEvidencePolicy,
    OfflineSigningKey, TrustedSourceKey,
};
use intyga_verify::execution::{
    check_execution_evidence_leaf, check_execution_evidence_leaf_at, verify_evidence_signature,
};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePublicKey;
use serde_json::{json, Value};

/// The committed conformance file — never the generator, so an unreviewed behaviour change fails.
/// The `/vectors/` spelling is what scripts/build-public-tree.sh rewrites to the copy
/// vendored into the public sdk-rust repository.
const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/vectors/verifier-parity-vectors.json"
);

fn trust_files() -> &'static Vec<Value> {
    static CELL: OnceLock<Value> = OnceLock::new();
    let v = CELL.get_or_init(|| {
        let text = std::fs::read_to_string(VECTORS).expect("read verifier-parity-vectors.json");
        serde_json::from_str(&text).expect("parse verifier-parity-vectors.json")
    });
    let cases = v["executionEvidence"]["trustFiles"]
        .as_array()
        .expect("executionEvidence.trustFiles");
    // An emptied section would otherwise pass by running nothing.
    assert!(
        !cases.is_empty(),
        "executionEvidence.trustFiles has no cases"
    );
    cases
}

#[test]
fn every_trust_file_vector() {
    let (mut accepted, mut refused) = (0, 0);
    for case in trust_files() {
        let name = case["name"].as_str().expect("case.name");
        let text = case["text"].as_str().expect("case.text");
        let result = parse_evidence_sources_file(text);
        if !case["ok"].as_bool().expect("case.ok") {
            let reason = result.expect_err(&format!("{name}: must be refused"));
            assert!(
                reason.starts_with("invalid evidence-sources file: "),
                "{name}: {reason}"
            );
            refused += 1;
            continue;
        }
        let file = result.unwrap_or_else(|e| panic!("{name}: must load, got {e}"));
        let policy = evidence_policy_from_file(&file);
        // A loaded file never yields an entry the verifier would keep as Malformed or drop.
        for keys in policy.trusted_sources.values() {
            for key in keys {
                assert!(
                    matches!(
                        key,
                        TrustedSourceKey::Key(_) | TrustedSourceKey::Bounded { .. }
                    ),
                    "{name}: {key:?}"
                );
            }
        }
        // did → keys in file order, each a bare string or {key, notBefore?, notAfter?} as written.
        assert_eq!(
            serde_json::to_value(&policy.trusted_sources).unwrap(),
            case["policy"],
            "{name}"
        );
        accepted += 1;
    }
    assert!(
        accepted > 0 && refused > 0,
        "both outcomes must be exercised"
    );
}

const PAYLOAD: &str = r#"{"actionType":"breaker.open","nonce":"4f6c1c9e-1b8a-4e2f-9d3a-7c2b5e8f0a1d","type":"div-intent-verification"}"#;
const NONCE: &str = "4f6c1c9e-1b8a-4e2f-9d3a-7c2b5e8f0a1d";
const SOURCE: &str = "did:example:relay-7";

fn source_key() -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[31] = 47;
    SigningKey::from_slice(&bytes).expect("a valid P-256 scalar")
}

fn spki(key: &SigningKey) -> String {
    let der = p256::PublicKey::from(key.verifying_key())
        .to_public_key_der()
        .expect("encode SPKI");
    STANDARD.encode(der.as_bytes())
}

fn ms(iso: &str) -> i64 {
    let t = parse_timestamp(iso).expect("a timestamp");
    i64::try_from(t.duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// The Evidence Record a gateway would commit for a statement this SDK built and signed.
fn signed_leaf(key: &SigningKey) -> Value {
    let statement = build_execution_evidence(&ExecutionEvidenceInput {
        approval_payload: PAYLOAD.into(),
        nonce: NONCE.into(),
        source: SOURCE.into(),
        verdict: "confirmed".into(),
        observation: json!({"breaker": "open"}).as_object().unwrap().clone(),
        sequence: 1,
        sampled_at: None,
        observed_at: Some("2026-10-05T14:02:11.000Z".into()),
    })
    .expect("build the statement");
    let signature = sign_execution_evidence(&statement, &OfflineSigningKey::P256(key.clone()))
        .expect("sign the statement");
    json!({
        "event": "EXECUTION_CONFIRMED",
        "outcome": "SUCCESS",
        "sigAlg": "ES256",
        "signerDid": SOURCE,
        "signerPublicKey": spki(key),
        "signedPayload": statement,
        "signature": signature,
    })
}

fn load(did: &str, public_keys: Value) -> ExecutionEvidencePolicy {
    let text = json!({
        "type": "intyga-evidence-sources",
        "v": 1,
        "sources": [{ "did": did, "label": "Relay 7", "publicKeys": public_keys }],
    })
    .to_string();
    evidence_policy_from_file(&parse_evidence_sources_file(&text).expect("load the file"))
}

#[test]
fn a_loaded_policy_trusts_a_statement_this_sdk_signed() {
    let key = source_key();
    let leaf = signed_leaf(&key);

    // A bare key: trusted at any time.
    let policy = load(SOURCE, json!(["AAAA", spki(&key)]));
    let signature = verify_evidence_signature(&leaf, Some(&policy));
    assert_eq!(
        (signature.status.as_str(), signature.trusted),
        ("verified", true),
        "{}",
        signature.reason
    );
    let check = check_execution_evidence_leaf(&leaf, Some(&policy));
    assert_eq!(
        (
            check.status.as_str(),
            check.trusted,
            check.verdict.as_deref()
        ),
        ("unbound", true, Some("confirmed")),
        "{}",
        check.reason
    );

    // The same key under another source's name establishes nothing for this one.
    let elsewhere = load("did:example:meter-3", json!([spki(&key)]));
    let check = check_execution_evidence_leaf(&leaf, Some(&elsewhere));
    assert_eq!(
        (check.status.as_str(), check.trusted),
        ("not_checked", false)
    );

    // Another key for this source does not verify the statement.
    let mut other = [0u8; 32];
    other[31] = 48;
    let wrong = load(
        SOURCE,
        json!([spki(&SigningKey::from_slice(&other).unwrap())]),
    );
    assert_eq!(
        verify_evidence_signature(&leaf, Some(&wrong)).status,
        "invalid"
    );
}

#[test]
fn a_bounded_key_trusts_only_inside_its_interval_at_the_anchored_time() {
    let key = source_key();
    let leaf = signed_leaf(&key);
    let policy = load(
        SOURCE,
        json!([{
            "key": spki(&key),
            "notBefore": "2026-10-01T00:00:00.000Z",
            "notAfter": "2026-10-05T18:00:00.000Z",
        }]),
    );
    let at =
        |anchored: Option<i64>| check_execution_evidence_leaf_at(&leaf, Some(&policy), anchored);

    // Both bounds are inclusive.
    for inside in [
        "2026-10-01T00:00:00.000Z",
        "2026-10-05T15:00:00.000Z",
        "2026-10-05T18:00:00.000Z",
    ] {
        let check = at(Some(ms(inside)));
        assert!(check.trusted, "{inside}: {}", check.reason);
    }
    // Outside the interval, or with nothing placing the record in time: the signature still
    // verifies, and establishes no trust.
    for outside in [
        Some(ms("2026-09-30T23:59:59.999Z")),
        Some(ms("2026-10-05T18:00:00.001Z")),
        None,
    ] {
        let check = at(outside);
        assert_eq!(
            (check.status.as_str(), check.trusted),
            ("unbound", false),
            "{outside:?}: {}",
            check.reason
        );
    }
}
