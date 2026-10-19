//! DEWP §4.7 execution evidence — the evidence source's side. An evidence source (a protection relay,
//! a meter, a measured-boot attester) is a party independent of the service that executed an approved
//! action. It observes the effect and signs a statement; your service relays it with
//! [`crate::Client::submit_evidence`]. The service never signs one itself: it does not hold the
//! source's key.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use intyga_verify::execution::{
    canonical_execution_evidence_statement, execution_payload_sha256, ExecutionEvidenceStatement,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::Signature;
use serde_json::{Map, Value};

use crate::offline::OfflineSigningKey;
use crate::support::{iso_from_ms, now_ms};

/// One observation to sign (DEWP §4.7.2). `approval_payload` is the approved DIV Intent Payload
/// (`receipt.canonical_payload`); its SHA-256 binds the statement to exactly those bytes.
#[derive(Debug, Clone)]
pub struct ExecutionEvidenceInput {
    pub approval_payload: String,
    /// The approval's DIV nonce.
    pub nonce: String,
    /// The source's identifier — what the relying party's evidence-source trust names.
    pub source: String,
    /// `confirmed` or `contradicted` (rule 5). A source that cannot decide does not sign.
    pub verdict: String,
    /// Domain-specific, covered by the signature; may be empty.
    pub observation: Map<String, Value>,
    /// The source's per-log statement counter (DEWP §4.7.2 rule 12): its own gapless count of
    /// statements it has signed for this log — one counter per log, incremented by exactly one per
    /// statement, never reused. It is what lets a verifier see a statement that was withheld. Keep it
    /// durable: a source that restarts from 1 signs a divergence.
    pub sequence: u64,
    /// When the measurement was taken (rule 11), in the DEWP §4.3 form. Defaults to `observed_at`.
    pub sampled_at: Option<String>,
    /// When the source produced the statement, in the DEWP §4.3 form. Defaults to now.
    pub observed_at: Option<String>,
}

/// The canonical statement bytes for one observation (DEWP §4.7.2). `Err` on input a verifier would
/// refuse (a `sequence` of 0, `sampled_at` later than `observed_at`, non-portable numbers, more than
/// 64 levels, …), so a source never signs bytes a verifier rejects as malformed.
pub fn build_execution_evidence(input: &ExecutionEvidenceInput) -> Result<String, String> {
    let observed_at = input
        .observed_at
        .clone()
        .unwrap_or_else(|| iso_from_ms(now_ms(None)));
    canonical_execution_evidence_statement(&ExecutionEvidenceStatement {
        nonce: input.nonce.clone(),
        payload_sha256: execution_payload_sha256(&input.approval_payload),
        observation: input.observation.clone(),
        sampled_at: input
            .sampled_at
            .clone()
            .unwrap_or_else(|| observed_at.clone()),
        observed_at,
        sequence: input.sequence,
        source: input.source.clone(),
        verdict: input.verdict.clone(),
    })
}

/// ES256 (P-256, IEEE P1363 `r‖s`) signature over the statement bytes, base64 — what
/// [`crate::Client::submit_evidence`] relays.
pub fn sign_execution_evidence(
    statement: &str,
    private_key: &OfflineSigningKey,
) -> Result<String, String> {
    let key = private_key.signing_key().map_err(|why| {
        format!("could not read the private key as a P-256 (prime256v1) private key: {why}")
    })?;
    let signature: Signature = key.sign(statement.as_bytes());
    Ok(STANDARD.encode(signature.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use intyga_verify::execution::{
        parse_execution_evidence_statement, verify_evidence_signature, ExecutionEvidencePolicy,
        TrustedSourceKey,
    };
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    const PAYLOAD: &str = r#"{"actionType":"breaker.open","nonce":"4f6c1c9e-1b8a-4e2f-9d3a-7c2b5e8f0a1d","type":"div-intent-verification"}"#;
    const SOURCE: &str = "did:example:relay-7";

    fn key(seed: u64) -> SigningKey {
        let mut bytes = [0u8; 32];
        bytes[24..].copy_from_slice(&seed.to_be_bytes());
        SigningKey::from_slice(&bytes).expect("a valid P-256 scalar")
    }

    fn spki(key: &SigningKey) -> String {
        STANDARD.encode(
            p256::PublicKey::from(key.verifying_key())
                .to_public_key_der()
                .unwrap()
                .as_bytes(),
        )
    }

    fn input() -> ExecutionEvidenceInput {
        ExecutionEvidenceInput {
            approval_payload: PAYLOAD.into(),
            nonce: "4f6c1c9e-1b8a-4e2f-9d3a-7c2b5e8f0a1d".into(),
            source: SOURCE.into(),
            verdict: "confirmed".into(),
            observation: json!({"breaker": "open", "currentA": 0})
                .as_object()
                .unwrap()
                .clone(),
            sequence: 418,
            sampled_at: None,
            observed_at: Some("2026-10-05T14:02:11.000Z".into()),
        }
    }

    fn leaf(statement: &str, signature: &str, spki: &str) -> Value {
        json!({
            "event": "EXECUTION_CONFIRMED",
            "outcome": "SUCCESS",
            "sigAlg": "ES256",
            "signerDid": SOURCE,
            "signerPublicKey": spki,
            "signedPayload": statement,
            "signature": signature,
        })
    }

    #[test]
    fn builds_the_nine_member_statement_over_the_payload_hash() {
        let bytes = build_execution_evidence(&input()).unwrap();
        let expected_hash = Sha256::digest(PAYLOAD.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        assert_eq!(
            bytes,
            format!(
                "{{\"approval\":{{\"nonce\":\"4f6c1c9e-1b8a-4e2f-9d3a-7c2b5e8f0a1d\",\"payloadSha256\":\"{expected_hash}\"}},\"observation\":{{\"breaker\":\"open\",\"currentA\":0}},\"observedAt\":\"2026-10-05T14:02:11.000Z\",\"sampledAt\":\"2026-10-05T14:02:11.000Z\",\"sequence\":418,\"source\":\"did:example:relay-7\",\"type\":\"dewp-execution-evidence\",\"v\":1,\"verdict\":\"confirmed\"}}"
            )
        );
        let parsed = parse_execution_evidence_statement(&bytes).unwrap();
        // `sampled_at` defaults to `observed_at`; an explicit earlier sample is kept.
        assert_eq!(parsed.sampled_at, parsed.observed_at);
        assert_eq!(parsed.sequence, 418);
        let mut sampled = input();
        sampled.sampled_at = Some("2026-10-05T14:02:09.500Z".into());
        let parsed =
            parse_execution_evidence_statement(&build_execution_evidence(&sampled).unwrap())
                .unwrap();
        assert_eq!(parsed.sampled_at, "2026-10-05T14:02:09.500Z");
    }

    #[test]
    fn observed_at_defaults_to_now_in_the_dewp_form() {
        let mut now = input();
        now.observed_at = None;
        let parsed =
            parse_execution_evidence_statement(&build_execution_evidence(&now).unwrap()).unwrap();
        assert_eq!(parsed.observed_at.len(), 24);
        assert!(parsed.observed_at.ends_with('Z'));
        assert_eq!(parsed.sampled_at, parsed.observed_at);
    }

    #[test]
    fn refuses_what_a_verifier_refuses() {
        let mut zero = input();
        zero.sequence = 0;
        assert!(build_execution_evidence(&zero).is_err());
        let mut late_sample = input();
        late_sample.sampled_at = Some("2026-10-05T14:02:11.001Z".into());
        assert!(build_execution_evidence(&late_sample).is_err());
        let mut undecided = input();
        undecided.verdict = "unsure".into();
        assert!(build_execution_evidence(&undecided).is_err());
        let mut huge = input();
        huge.observation
            .insert("n".into(), json!(9_007_199_254_740_992u64));
        assert!(build_execution_evidence(&huge).is_err());
        let mut bad_time = input();
        bad_time.observed_at = Some("2026-10-05T14:02:11Z".into());
        assert!(build_execution_evidence(&bad_time).is_err());
    }

    #[test]
    fn signature_verifies_under_evidence_source_trust() {
        let signer = key(7);
        let statement = build_execution_evidence(&input()).unwrap();
        let signature =
            sign_execution_evidence(&statement, &OfflineSigningKey::P256(signer.clone())).unwrap();
        // IEEE P1363: exactly r‖s, 64 bytes.
        assert_eq!(STANDARD.decode(&signature).unwrap().len(), 64);
        let leaf = leaf(&statement, &signature, &spki(&signer));

        // Without a policy the embedded key verifies the bytes but establishes no trust.
        let embedded = verify_evidence_signature(&leaf, None);
        assert_eq!(
            (embedded.status.as_str(), embedded.trusted),
            ("verified", false)
        );

        // Under the relying party's evidence-source trust it is trusted.
        let policy = ExecutionEvidencePolicy {
            trusted_sources: BTreeMap::from([(
                SOURCE.to_string(),
                vec![TrustedSourceKey::Key(spki(&signer))],
            )]),
        };
        let trusted = verify_evidence_signature(&leaf, Some(&policy));
        assert_eq!(
            (trusted.status.as_str(), trusted.trusted),
            ("verified", true)
        );

        // Another key for the same source does not verify it; a changed byte breaks it.
        let other = ExecutionEvidencePolicy {
            trusted_sources: BTreeMap::from([(
                SOURCE.to_string(),
                vec![TrustedSourceKey::Key(spki(&key(8)))],
            )]),
        };
        assert_eq!(
            verify_evidence_signature(&leaf, Some(&other)).status,
            "invalid"
        );
        let tampered = leaf.clone();
        let mut tampered = tampered;
        tampered["signedPayload"] =
            Value::String(statement.replace("\"sequence\":418", "\"sequence\":419"));
        assert_eq!(
            verify_evidence_signature(&tampered, Some(&policy)).status,
            "invalid"
        );
    }

    #[test]
    fn signs_with_a_pem_key_too() {
        use p256::pkcs8::EncodePrivateKey;
        let signer = key(9);
        let pem = signer
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let statement = build_execution_evidence(&input()).unwrap();
        let signature = sign_execution_evidence(&statement, &OfflineSigningKey::Pem(pem)).unwrap();
        let leaf = leaf(&statement, &signature, &spki(&signer));
        assert_eq!(verify_evidence_signature(&leaf, None).status, "verified");
        assert!(
            sign_execution_evidence(&statement, &OfflineSigningKey::Pem("nope".into()))
                .unwrap_err()
                .contains("P-256")
        );
    }
}
