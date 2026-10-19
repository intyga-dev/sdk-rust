//! The relying party's evidence-source trust file for DEWP §4.7 execution evidence — a port of
//! `packages/sdk/src/evidence-sources.ts`. The contract is docs/API.md §2e, "The evidence-source
//! trust file"; the cases every loader agrees on are `executionEvidence.trustFiles` in the shared
//! `verifier-parity-vectors.json`.
//!
//! Deliberately a separate file from the approver trust anchor ([`crate::trust_anchor`]): an approver
//! is not an independent observer of the action they approved, and a source key accepted as an
//! approver key would let a sensor approve (DEWP §4.7.5). Like the trust anchor, it carries no
//! signature — adopting it into your configuration is the act of trust.

use std::collections::HashSet;

use intyga_verify::execution::{ExecutionEvidencePolicy, TrustedSourceKey};
use serde_json::{Map, Value};

use crate::support::{iso_from_ms, parse_rfc3339_ms};
use crate::trust_anchor::js;

/// The file's `type` discriminator.
pub const EVIDENCE_SOURCES_FILE_TYPE: &str = "intyga-evidence-sources";

/// The only members a key object may have.
const KEY_MEMBERS: [&str; 3] = ["key", "notBefore", "notAfter"];

/// One key of a source (DEWP §4.7.5), exactly as the file wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceSourceKey {
    /// A bare base64 SPKI P-256 key, valid at any time.
    Key(String),
    /// `{ key, notBefore?, notAfter? }`: the key with a validity interval, each bound a DEWP §4.3
    /// timestamp, both inclusive, either optional (an object with neither stays in this form). A
    /// bounded key establishes trust only when the Evidence Record's ANCHORED time lies inside the
    /// interval — write the source's registration time from the console's Evidence Sources page as
    /// `notBefore`, and as `notAfter` the earliest witness time of the first checkpoint anchored after
    /// its revocation (not the revocation instant, which would refuse every statement anchored later),
    /// so a statement accepted before the revocation keeps its trust and one after does not.
    Bounded {
        key: String,
        not_before: Option<String>,
        not_after: Option<String>,
    },
}

impl From<EvidenceSourceKey> for TrustedSourceKey {
    fn from(key: EvidenceSourceKey) -> Self {
        match key {
            EvidenceSourceKey::Key(key) => TrustedSourceKey::Key(key),
            EvidenceSourceKey::Bounded {
                key,
                not_before,
                not_after,
            } => TrustedSourceKey::Bounded {
                key,
                not_before,
                not_after,
            },
        }
    }
}

/// One evidence source: its identifier (its statements' `source`) and the keys that speak for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSource {
    pub did: String,
    /// In file order; never empty.
    pub public_keys: Vec<EvidenceSourceKey>,
    /// Display only.
    pub label: Option<String>,
}

/// A parsed, validated evidence-sources file (`type` `intyga-evidence-sources`, `v` 1). Members of
/// the file or of a source other than the ones below are ignored, as the contract says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSourcesFile {
    /// In file order; never empty, every `did` unique.
    pub sources: Vec<EvidenceSource>,
}

fn fail<T>(detail: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("invalid evidence-sources file: {detail}"))
}

/// `[A-Za-z0-9+/]+` with up to two `=`: the standard alphabet only, unlike the trust anchor's.
fn is_base64(s: &str) -> bool {
    let body = s.trim_end_matches('=');
    s.len() - body.len() <= 2
        && !body.is_empty()
        && body
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
}

/// A DEWP §4.3 timestamp (`YYYY-MM-DDTHH:mm:ss.sssZ`, ASCII digits) naming a real instant, as Unix
/// milliseconds. The shape alone admits 30 February and hour 24, so the value must also round-trip,
/// as the reference's `Date.parse` + `toISOString()` does: a bound the loader accepted but the
/// verifier refused would load cleanly and then silently trust nothing.
fn dewp_timestamp_ms(s: &str) -> Option<i64> {
    const SHAPE: &[u8; 24] = b"dddd-dd-ddTdd:dd:dd.dddZ";
    let b = s.as_bytes();
    let shaped = b.len() == SHAPE.len()
        && b.iter().zip(SHAPE).all(|(c, p)| match p {
            b'd' => c.is_ascii_digit(),
            literal => c == literal,
        });
    if !shaped {
        return None;
    }
    let ms = parse_rfc3339_ms(s)?;
    (iso_from_ms(ms) == s).then_some(ms)
}

/// One bound of a key object: `Ok(None)` when absent, the timestamp and its instant when valid.
fn bound(
    did: &str,
    entry: &Map<String, Value>,
    field: &str,
) -> Result<Option<(String, i64)>, String> {
    let Some(value) = entry.get(field) else {
        return Ok(None);
    };
    match value
        .as_str()
        .and_then(|s| Some((s, dewp_timestamp_ms(s)?)))
    {
        Some((s, ms)) => Ok(Some((s.to_owned(), ms))),
        // `null`, a number or a malformed string: present, so never "no bound".
        None => fail(format!(
            "source {did}: {field} must be a YYYY-MM-DDTHH:mm:ss.sssZ timestamp"
        )),
    }
}

fn parse_key(did: &str, key: &Value) -> Result<EvidenceSourceKey, String> {
    let entry = match key {
        Value::String(k) if is_base64(k) => return Ok(EvidenceSourceKey::Key(k.clone())),
        Value::String(_) => {
            return fail(format!(
                "source {did}: every publicKeys[] entry must be a base64 SPKI key"
            ))
        }
        Value::Object(entry) => entry,
        _ => {
            return fail(format!(
                "source {did}: every publicKeys[] entry must be a base64 SPKI key or {{ key, notBefore?, notAfter? }}"
            ))
        }
    };
    let key = match entry.get("key") {
        Some(Value::String(k)) if is_base64(k) => k.clone(),
        _ => {
            return fail(format!(
                "source {did}: every publicKeys[] entry must carry a base64 SPKI key"
            ))
        }
    };
    // Exactly these members: a misspelt bound (`notafter`, `revokedAt`) must not read as "no bound".
    if let Some(member) = entry.keys().find(|m| !KEY_MEMBERS.contains(&m.as_str())) {
        return fail(format!(
            "source {did}: unexpected member \"{member}\" in a publicKeys[] entry (only key, notBefore, notAfter)"
        ));
    }
    let not_before = bound(did, entry, "notBefore")?;
    let not_after = bound(did, entry, "notAfter")?;
    if let (Some((_, from)), Some((_, to))) = (&not_before, &not_after) {
        if from > to {
            return fail(format!("source {did}: notBefore is later than notAfter"));
        }
    }
    Ok(EvidenceSourceKey::Bounded {
        key,
        not_before: not_before.map(|(s, _)| s),
        not_after: not_after.map(|(s, _)| s),
    })
}

/// Parse and validate an evidence-sources file, refusing the whole file with a precise,
/// single-problem reason — it is security configuration, so a malformed one must fail at load time
/// rather than surface later as statements that silently establish no trust.
pub fn parse_evidence_sources_file(json_text: &str) -> Result<EvidenceSourcesFile, String> {
    let raw: Value = match serde_json::from_str(json_text) {
        Ok(v) => v,
        Err(e) => return fail(format!("not valid JSON ({e})")),
    };
    let Some(obj) = raw.as_object() else {
        return fail("root must be an object");
    };
    if obj.get("type").and_then(Value::as_str) != Some(EVIDENCE_SOURCES_FILE_TYPE) {
        return fail(format!(
            "type must be \"{EVIDENCE_SOURCES_FILE_TYPE}\" — approver trust (intyga-trust-anchor) is a separate file"
        ));
    }
    // The JSON number 1, as the reference's `=== 1` reads it: never the string "1", `true` or 1.5.
    if obj.get("v").and_then(Value::as_f64) != Some(1.0) {
        return fail(format!(
            "unsupported version {} (expected 1)",
            js(obj.get("v"))
        ));
    }
    let entries = match obj.get("sources").and_then(Value::as_array) {
        Some(a) if !a.is_empty() => a,
        _ => return fail("sources must be a non-empty array — an empty file would trust nobody"),
    };

    let mut seen: HashSet<&str> = HashSet::new();
    let mut sources = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            return fail("every sources[] entry must be an object");
        };
        let did = match entry.get("did") {
            Some(Value::String(d)) if !d.is_empty() => d,
            _ => return fail("every source needs a non-empty did"),
        };
        if !seen.insert(did) {
            return fail(format!("duplicate source {did}"));
        }
        let keys = match entry.get("publicKeys").and_then(Value::as_array) {
            Some(k) if !k.is_empty() => k,
            _ => {
                return fail(format!(
                    "source {did}: publicKeys must be a non-empty array"
                ))
            }
        };
        let public_keys = keys
            .iter()
            .map(|key| parse_key(did, key))
            .collect::<Result<Vec<_>, _>>()?;
        let label = match entry.get("label") {
            None => None,
            Some(Value::String(l)) => Some(l.clone()),
            Some(_) => return fail(format!("source {did}: label must be a string")),
        };
        sources.push(EvidenceSource {
            did: did.clone(),
            public_keys,
            label,
        });
    }
    Ok(EvidenceSourcesFile { sources })
}

/// The verifier's evidence-source trust from a parsed file: each `did` to its keys, in file order,
/// exactly as written. Pass it as `ExecutionOptions.evidence_policy` to
/// `intyga_verify::bundle::verify_evidence_bundle_with_execution`. A loaded file only ever yields
/// [`TrustedSourceKey::Key`] and [`TrustedSourceKey::Bounded`]: whatever the verifier would keep as
/// `Malformed` or drop as `Unusable`, the loader has already refused.
pub fn evidence_policy_from_file(file: &EvidenceSourcesFile) -> ExecutionEvidencePolicy {
    ExecutionEvidencePolicy {
        trusted_sources: file
            .sources
            .iter()
            .map(|s| {
                let keys = s.public_keys.iter().cloned().map(TrustedSourceKey::from);
                (s.did.clone(), keys.collect())
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFapJVK9jXaesH8lZ1Xk3QylMJW/8oKuLLr+3DSXgWjHI4TwJye6MhBYcWxfgh3goR2H4ESC2+3j7dPB8IhUbIw==";

    fn file(public_keys: &str) -> String {
        format!(
            r#"{{"type":"intyga-evidence-sources","v":1,"sources":[{{"did":"did:example:relay-7","publicKeys":{public_keys}}}]}}"#
        )
    }

    fn refusal(text: &str) -> String {
        parse_evidence_sources_file(text).expect_err("refused")
    }

    #[test]
    fn keeps_source_and_key_order_and_labels() {
        let text = format!(
            r#"{{"type":"intyga-evidence-sources","v":1,"sources":[
                {{"did":"did:example:z","publicKeys":["AAAA",{{"key":"{KEY}","notAfter":"2026-10-05T18:00:00.000Z"}},"BBBB"],"label":"Relay"}},
                {{"did":"did:example:a","publicKeys":[{{"key":"CCCC"}}]}}]}}"#
        );
        let parsed = parse_evidence_sources_file(&text).unwrap();
        let dids: Vec<&str> = parsed.sources.iter().map(|s| s.did.as_str()).collect();
        assert_eq!(dids, ["did:example:z", "did:example:a"]);
        assert_eq!(parsed.sources[0].label.as_deref(), Some("Relay"));
        assert_eq!(parsed.sources[1].label, None);
        assert_eq!(
            parsed.sources[0].public_keys,
            [
                EvidenceSourceKey::Key("AAAA".into()),
                EvidenceSourceKey::Bounded {
                    key: KEY.into(),
                    not_before: None,
                    not_after: Some("2026-10-05T18:00:00.000Z".into()),
                },
                EvidenceSourceKey::Key("BBBB".into()),
            ]
        );
        let policy = evidence_policy_from_file(&parsed);
        assert_eq!(
            policy.trusted_sources["did:example:z"],
            [
                TrustedSourceKey::Key("AAAA".into()),
                TrustedSourceKey::Bounded {
                    key: KEY.into(),
                    not_before: None,
                    not_after: Some("2026-10-05T18:00:00.000Z".into()),
                },
                TrustedSourceKey::Key("BBBB".into()),
            ]
        );
        // An object with neither bound stays an object, exactly as written.
        assert_eq!(
            serde_json::to_value(&policy.trusted_sources["did:example:a"]).unwrap(),
            serde_json::json!([{ "key": "CCCC" }])
        );
    }

    #[test]
    fn version_is_the_json_number_one() {
        let with =
            |v: &str| file(&format!(r#"["{KEY}"]"#)).replace(r#""v":1"#, &format!(r#""v":{v}"#));
        // The reference compares with `=== 1`, so every spelling of the number 1 is version 1.
        for one in ["1", "1.0", "1e0"] {
            assert!(parse_evidence_sources_file(&with(one)).is_ok(), "{one}");
        }
        for other in ["\"1\"", "1.5", "true", "null", "2", "0"] {
            assert!(
                refusal(&with(other)).contains("unsupported version"),
                "{other}"
            );
        }
        assert!(
            refusal(&with("1").replace(r#""v":1,"#, "")).contains("unsupported version undefined")
        );
    }

    #[test]
    fn every_refusal_names_its_problem() {
        let cases: [(String, &str); 12] = [
            ("[]".into(), "root must be an object"),
            ("{".into(), "not valid JSON"),
            (
                file(r#"["AAAA"]"#).replace("intyga-evidence-sources", "intyga-trust-anchor"),
                "approver trust (intyga-trust-anchor) is a separate file",
            ),
            (
                file("[]"),
                "source did:example:relay-7: publicKeys must be a non-empty array",
            ),
            (
                file(r#"["not base64!"]"#),
                "every publicKeys[] entry must be a base64 SPKI key",
            ),
            (file("[7]"), "or { key, notBefore?, notAfter? }"),
            (
                file(r#"[{"key":"x y"}]"#),
                "must carry a base64 SPKI key",
            ),
            (
                file(r#"[{"key":"AAAA","notafter":"2026-10-05T18:00:00.000Z"}]"#),
                "unexpected member \"notafter\"",
            ),
            (
                file(r#"[{"key":"AAAA","notAfter":"2026-02-29T00:00:00.000Z"}]"#),
                "notAfter must be a YYYY-MM-DDTHH:mm:ss.sssZ timestamp",
            ),
            (
                file(r#"[{"key":"AAAA","notBefore":null}]"#),
                "notBefore must be a YYYY-MM-DDTHH:mm:ss.sssZ timestamp",
            ),
            (
                file(
                    r#"[{"key":"AAAA","notBefore":"2026-10-05T18:00:00.001Z","notAfter":"2026-10-05T18:00:00.000Z"}]"#,
                ),
                "notBefore is later than notAfter",
            ),
            (
                r#"{"type":"intyga-evidence-sources","v":1,"sources":[{"did":"d","publicKeys":["AAAA"]},{"did":"d","publicKeys":["BBBB"]}]}"#.into(),
                "duplicate source d",
            ),
        ];
        for (text, expected) in cases {
            let reason = refusal(&text);
            assert!(
                reason.starts_with("invalid evidence-sources file: "),
                "{reason}"
            );
            assert!(reason.contains(expected), "{reason} lacks {expected}");
        }
    }

    #[test]
    fn timestamps_must_name_a_real_instant() {
        assert_eq!(dewp_timestamp_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(
            dewp_timestamp_ms("2024-02-29T23:59:59.999Z"),
            Some(1_709_251_199_999)
        );
        assert!(dewp_timestamp_ms("0000-01-01T00:00:00.000Z").is_some());
        for bad in [
            "2026-02-29T00:00:00.000Z", // not a leap year
            "2026-04-31T00:00:00.000Z",
            "2026-10-05T24:00:00.000Z",
            "2026-10-05T18:60:00.000Z",
            "2026-10-05T18:00:60.000Z",
            "2026-13-01T00:00:00.000Z",
            "2026-10-05T18:00:00.00Z",
            "2026-10-05T18:00:00.0000Z",
            "2026-10-05t18:00:00.000Z",
            "2026-10-05T18:00:00.000z",
            "+02026-10-05T18:00:00.000Z",
            "2026-10-05T18:00:00.000Z ",
            "２０２６-10-01T00:00:00.000Z",
        ] {
            assert_eq!(dewp_timestamp_ms(bad), None, "{bad}");
        }
    }
}
