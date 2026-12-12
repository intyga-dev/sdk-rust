//! The Rust SDK against the shared offline-approval conformance vectors
//! (packages/mcp-schemas/vectors/offline-approval-vectors.json, docs/OFFLINE-APPROVAL-SDK.md), run
//! section by section the way the reference harness `packages/sdk/src/offline-vectors.test.ts` runs
//! them. Every section and every case must pass.

mod common;

use std::cell::Cell;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use common::*;
use intyga_sdk::{
    approver_anchor_excluding, create_offline_challenge, decode_challenge_envelope,
    decode_signature_envelope, encode_signature_envelope, parse_trust_anchor_file,
    requirement_for_optional_requester, sign_challenge_envelope, sign_dual_payload,
    trust_anchor_approvers, trust_anchor_enrolled_device_keys, try_approver_anchor_excluding,
    use_offline_approval, verify_trust_bundle_with_pq, ApprovalWitness, ApproverTrustAnchor,
    BundleAnchorPurpose, ChallengeOptions, DualPrivateKey, OfflineAction, OfflineApprovalOptions,
    OfflineSigningKey, RequesterIdentity, SignOptions, TrustAnchorPurpose, TrustBundle,
    TrustBundlePqPin, VerifiedDelegation, DUAL_KEY_UNSUPPORTED_REASON, PQ_UNSUPPORTED_REASON,
};
use intyga_verify::dual::{ml_dsa_supported, DUAL_SIG_ALG, ML_DSA_UNSUPPORTED_REASON};
use p256::ecdsa::signature::Verifier;
use p256::pkcs8::DecodePublicKey;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

fn cases(section: &str) -> &'static Vec<Value> {
    let cases = v()[section]
        .as_array()
        .unwrap_or_else(|| panic!("section {section} is missing"));
    // An emptied section would otherwise pass by running nothing.
    assert!(!cases.is_empty(), "section {section} has no cases");
    cases
}

fn name(c: &Value) -> &str {
    c["name"].as_str().unwrap_or("(unnamed)")
}

fn ok(c: &Value) -> bool {
    c["ok"].as_bool().expect("case.ok")
}

/// The vectors' reasons name TypeScript APIs; rewrite them to this port's own names
/// (packages/mcp-schemas/vectors/api-name-hints.json): every token, longest first, becomes a
/// placeholder, then every placeholder becomes the Rust spelling — one pass, never rescanned.
fn localized(text: &str) -> String {
    let hints: Value = serde_json::from_str(include_str!(
        "../vectors/api-name-hints.json"
    ))
    .unwrap();
    let tokens: Vec<&str> = hints["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    let map = hints["rust"].as_object().unwrap();
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    let mut want = tokens.clone();
    keys.sort_unstable();
    want.sort_unstable();
    assert_eq!(
        keys, want,
        "the Rust api-name map must name exactly the shared tokens"
    );
    let mut order = tokens.clone();
    order.sort_by_key(|t| std::cmp::Reverse(t.len()));
    let mut out = text.to_string();
    for (i, token) in order.iter().enumerate() {
        out = out.replace(token, &format!("\u{0}{i}\u{0}"));
    }
    for (i, token) in order.iter().enumerate() {
        out = out.replace(&format!("\u{0}{i}\u{0}"), map[*token].as_str().unwrap());
    }
    out
}

/// Every refusal carries the reference reason: exact `reason`, or `reasonPrefix` where the text
/// embeds a library message (docs/OFFLINE-APPROVAL-SDK.md, "Running the vectors").
fn assert_reason(c: &Value, got: Option<&str>) {
    if let Some(want) = c.get("reason").and_then(Value::as_str) {
        assert_eq!(got, Some(localized(want).as_str()), "{}: reason", name(c));
    } else if let Some(prefix) = c.get("reasonPrefix").and_then(Value::as_str) {
        let prefix = localized(prefix);
        let prefix = prefix.as_str();
        assert!(
            got.is_some_and(|g| g.starts_with(prefix)),
            "{}: reason {got:?} lacks prefix {prefix:?}",
            name(c)
        );
    } else {
        panic!(
            "{}: a refusal vector must carry reason or reasonPrefix",
            name(c)
        );
    }
}

/// `{dids, keys: {did: resolveKey(did) ?? null}}` for every DID in `probe`.
fn anchor_view(anchor: &ApproverTrustAnchor, probe: &[String]) -> (Value, Map<String, Value>) {
    let ApproverTrustAnchor::DidsMultiKey { dids, resolve } = anchor else {
        panic!("expected a DID-mode multi-key anchor");
    };
    let mut keys = Map::new();
    for did in probe {
        let resolved = resolve(did);
        keys.insert(
            did.clone(),
            if resolved.is_empty() {
                Value::Null
            } else {
                json!(resolved)
            },
        );
    }
    (json!(dids), keys)
}

/// ADR 032 `dualKeys`: the P-256 half from `p256Seed` (`keyDerivation`), the ML-DSA-65 half from
/// ξ = SHA-256(UTF-8(`mlDsaSeed`)) through the seed-only PKCS#8 form.
fn dual_key(id: &str) -> (&'static Value, DualPrivateKey) {
    let k = &v()["dualKeys"][id];
    assert!(k.is_object(), "no dual key {id}");
    let xi: [u8; 32] = Sha256::digest(str_of(&k["mlDsaSeed"]).as_bytes()).into();
    (
        k,
        DualPrivateKey::from_ml_dsa_seed(key_from_seed(str_of(&k["p256Seed"])), xi),
    )
}

/// Without the `pq` feature a pinned ML-DSA-65 key refuses the bundle before any PQ check; only a
/// fault found earlier (the RS256 signature, `order-pq-rs256-checked-first`) keeps its own reason.
fn assert_pq_unsupported(c: &Value, got: Option<&str>) {
    let pinned = c
        .get("reason")
        .and_then(Value::as_str)
        .map(localized)
        .filter(|_| !ok(c));
    assert!(
        got == Some(PQ_UNSUPPORTED_REASON) || (pinned.is_some() && got == pinned.as_deref()),
        "{}: {got:?} without ML-DSA support",
        name(c)
    );
}

#[test]
fn derives_every_published_dual_key_from_its_seeds() {
    let keys = v()["dualKeys"].as_object().expect("dualKeys");
    assert!(!keys.is_empty());
    for (id, k) in keys {
        let (_, pair) = dual_key(id);
        match sign_dual_payload("{}", &pair) {
            Ok((public_key, signature)) => {
                assert_eq!(public_key, str_of(&k["publicKey"]), "{id}");
                assert!(intyga_verify::dual::verify_dual_signature(
                    &public_key,
                    "{}",
                    &signature
                ));
            }
            Err(reason) => {
                assert!(!ml_dsa_supported(), "{id}: {reason}");
                assert_eq!(reason, DUAL_KEY_UNSUPPORTED_REASON);
                // The P-256 half still derives by the shared rule.
                assert_eq!(
                    STANDARD.decode(str_of(&k["publicKey"])).unwrap()[..91],
                    STANDARD.decode(spki_of(pair.p256())).unwrap()[..],
                    "{id}"
                );
            }
        }
    }
}

fn bundle() -> TrustBundle {
    serde_json::from_value(v()["bundle"].clone()).expect("the vectors' bundle parses")
}

#[test]
fn derives_every_published_key_from_its_seed() {
    for (id, p) in v()["people"].as_object().unwrap() {
        for (kind, k) in p["keys"].as_object().unwrap() {
            let derived = spki_of(&key_from_seed(str_of(&k["seed"])));
            assert_eq!(derived, str_of(&k["spki"]), "{id}/{kind}");
        }
    }
}

#[test]
fn trust_bundle() {
    for c in cases("trustBundle") {
        // A case may pin its own gateway key (e.g. `pinned-key-not-rsa`); otherwise the shared one.
        let jwk = c.get("gatewayJwk").unwrap_or(&v()["gatewayJwk"]);
        // ADR 032: the PQ pin is present exactly when the case carries `gatewayPqJwk`.
        let r = verify_trust_bundle_with_pq(
            str_of(&c["jws"]),
            jwk,
            Some(at(str_of(&c["asOf"]))),
            TrustBundlePqPin {
                gateway_pq_jwk: c.get("gatewayPqJwk"),
                pq_signature: c["pqSignature"].as_str(),
            },
        );
        if !ml_dsa_supported() && c.get("gatewayPqJwk").is_some() {
            assert_pq_unsupported(c, r.as_ref().err().map(String::as_str));
            continue;
        }
        assert_eq!(r.is_ok(), ok(c), "{}: {:?}", name(c), r.as_ref().err());
        match r {
            Ok(b) => assert_eq!(
                serde_json::to_value(&b).unwrap(),
                c["bundle"],
                "{}",
                name(c)
            ),
            Err(reason) => assert_reason(c, Some(&reason)),
        }
    }
}

#[test]
fn bundle_anchor() {
    for c in cases("bundleAnchor") {
        let mut b = bundle();
        if !c["approvers"].is_null() {
            b.approvers = serde_json::from_value(c["approvers"].clone()).unwrap();
        }
        if !c["controllerKeys"].is_null() {
            b.controller_keys = Some(serde_json::from_value(c["controllerKeys"].clone()).unwrap());
        }
        let excluded: Vec<String> = if c["excludedDids"].is_null() {
            Vec::new()
        } else {
            serde_json::from_value(c["excludedDids"].clone()).unwrap()
        };
        let limit: Option<Vec<String>> = serde_json::from_value(c["limitToDids"].clone()).unwrap();
        let purpose = match str_of(&c["purpose"]) {
            "ordinary" => BundleAnchorPurpose::Ordinary,
            "offline-intent" => BundleAnchorPurpose::OfflineIntent,
            other => panic!("unknown purpose {other}"),
        };
        let checked = try_approver_anchor_excluding(&b, limit.as_deref(), purpose, &excluded);
        assert_eq!(checked.is_ok(), ok(c), "{}", name(c));
        if let Err(reason) = &checked {
            assert_reason(c, Some(reason));
        }
        // The legacy form must fail CLOSED with an empty anchor wherever the checked form refuses.
        let anchor = approver_anchor_excluding(&b, limit.as_deref(), purpose, &excluded);
        let probe: Vec<String> = c["expect"]["keys"]
            .as_object()
            .map(|keys| keys.keys().cloned().collect())
            .unwrap_or_else(|| {
                b.approvers
                    .iter()
                    .map(|approver| approver.did.clone())
                    .collect()
            });
        let (dids, keys) = anchor_view(&anchor, &probe);
        if !ok(c) {
            assert_eq!(dids, json!([]), "{} must fail closed", name(c));
            assert!(
                keys.values().all(Value::is_null),
                "{} resolved a key after refusal: {keys:?}",
                name(c)
            );
            continue;
        }
        assert_eq!(dids, c["expect"]["dids"], "{c}");
        assert_eq!(Value::Object(keys), c["expect"]["keys"], "{c}");
    }
}

#[test]
fn requirement_for_section() {
    for c in cases("requirementFor") {
        let mut raw = v()["bundle"].clone();
        // `bundleVersion` overrides `v` (DIV §5a.4: version 2 carries requireEnrolledDevice, version 3
        // requirePostQuantum).
        if let Some(version) = c.get("bundleVersion") {
            raw["v"] = version.clone();
        }
        raw["policy"] = c["policy"].clone();
        raw["unmatchedActionPolicy"] = c["unmatchedActionPolicy"].clone();
        if !c["requesterControllers"].is_null() {
            raw["requesterControllers"] = c["requesterControllers"].clone();
        }
        // A bundle the type system cannot hold is one requirement_for could never select from.
        let got = serde_json::from_value::<TrustBundle>(raw)
            .ok()
            .and_then(|b| {
                requirement_for_optional_requester(
                    &b,
                    str_of(&c["actionType"]),
                    str_of(&c["display"]),
                    c["requesterDid"].as_str(),
                )
            })
            .map(|r| serde_json::to_value(r).unwrap())
            .unwrap_or(Value::Null);
        assert_eq!(got, c["expect"], "{}", name(c));
    }
}

#[test]
fn trust_anchor_file() {
    for c in cases("trustAnchorFile") {
        let purpose = match c["purpose"].as_str() {
            Some("offline") => TrustAnchorPurpose::Offline,
            Some("online") | None => TrustAnchorPurpose::Online,
            Some(other) => panic!("unknown purpose {other}"),
        };
        let got = parse_trust_anchor_file(str_of(&c["text"]), purpose).map(|parsed| {
            let anchor = trust_anchor_approvers(&parsed, None);
            let ApproverTrustAnchor::DidsMultiKey { dids, .. } = &anchor else {
                panic!("expected a DID-mode multi-key anchor");
            };
            let (dids, keys) = anchor_view(&anchor, &dids.clone());
            let mut got = json!({
                "purpose": parsed.purpose.as_str(),
                "epoch": parsed.epoch,
                "dids": dids,
                "keys": keys,
            });
            if let Some(tenant_id) = &parsed.tenant_id {
                got["tenantId"] = json!(tenant_id);
            }
            // Present only when the file names some, as the reference harness spreads it.
            let enrolled_device_keys = trust_anchor_enrolled_device_keys(&parsed);
            if !enrolled_device_keys.is_empty() {
                got["enrolledDeviceKeys"] = json!(enrolled_device_keys);
            }
            got
        });
        assert_eq!(got.is_ok(), ok(c), "{}: {:?}", name(c), got.as_ref().err());
        match got {
            Ok(got) => assert_eq!(got, c["expect"], "{}", name(c)),
            Err(reason) => assert_reason(c, Some(&reason)),
        }
    }
}

#[test]
fn create_challenge() {
    let b = bundle();
    for c in cases("createChallenge") {
        let input = &c["input"];
        let mut case_bundle = b.clone();
        if let Some(tenant) = input.get("bundleTenantId") {
            case_bundle.tenant_id = tenant.as_str().map(str::to_owned);
        }
        if let Some(controllers) = input.get("bundleRequesterControllers") {
            case_bundle.requester_controllers =
                serde_json::from_value(controllers.clone()).unwrap();
        }
        // `bundleVersion` / `bundlePolicy` override the shared bundle's `v` and `policy`.
        if let Some(version) = input.get("bundleVersion") {
            case_bundle.v = version.as_i64().expect("bundleVersion is an integer");
        }
        if let Some(policy) = input.get("bundlePolicy") {
            case_bundle.policy = serde_json::from_value(policy.clone()).unwrap();
        }
        let action = OfflineAction {
            target: str_of(&input["target"]).into(),
            action_type: str_of(&input["actionType"]).into(),
            display: str_of(&input["display"]).into(),
            params: input["params"].clone(),
        };
        let requester: RequesterIdentity =
            serde_json::from_value(input["requester"].clone()).unwrap();
        let delegation = input.get("delegation").map(|d| VerifiedDelegation {
            delegated_to: serde_json::from_value(d["delegatedTo"].clone()).unwrap(),
            delegated_quorum: d["delegatedQuorum"].as_u64().unwrap() as u32,
            nonce: str_of(&d["nonce"]).into(),
            target: action.target.clone(),
            action_type: action.action_type.clone(),
            params: action.params.clone(),
            signers: Vec::new(),
            tenant_id: d.get("tenantId").and_then(Value::as_str).map(str::to_owned),
            ..Default::default()
        });
        // `window_minutes` is an integer, so a fractional window (`fractional-window`, 2.5) cannot
        // reach the API at all: the type boundary is this port's refusal, and the case must still
        // end refused. Anything else non-integral would be a harness bug, so it fails loudly.
        let window_minutes = match input.get("windowMinutes") {
            None => Ok(None),
            Some(w) => match w.as_i64() {
                Some(n) => Ok(Some(n)),
                None => {
                    let f = w.as_f64().expect("windowMinutes is a number");
                    assert!(
                        f.fract() != 0.0,
                        "{}: unexpected windowMinutes {w}",
                        name(c)
                    );
                    // The reference's own refusal for a non-integral window.
                    Err("windowMinutes must be a whole number of minutes".to_string())
                }
            },
        };
        let as_of = Some(at(str_of(&input["asOf"])));
        let r = match window_minutes {
            Ok(window_minutes) => create_offline_challenge(
                &case_bundle,
                &action,
                &requester,
                &ChallengeOptions {
                    window_minutes,
                    as_of,
                    nonce: input.get("nonce").map(|n| str_of(n).to_string()),
                    delegation,
                },
            ),
            // The reference checks the window after the tenant, target, rule and hardware checks and
            // before the nonce and delegation. Emulate that position: the same call with a valid
            // window, a safe nonce and no delegation reports any earlier refusal; otherwise the
            // fractional window is the first fault.
            Err(window_reason) => create_offline_challenge(
                &case_bundle,
                &action,
                &requester,
                &ChallengeOptions {
                    window_minutes: None,
                    as_of,
                    nonce: Some("off_window-probe".into()),
                    delegation: None,
                },
            )
            .and(Err(window_reason)),
        };
        assert_eq!(r.is_ok(), ok(c), "{}: {:?}", name(c), r.as_ref().err());
        let challenge = match r {
            Ok(challenge) => challenge,
            Err(reason) => {
                assert_reason(c, Some(&reason));
                continue;
            }
        };
        let got = serde_json::to_value(&challenge).unwrap();
        for (field, want) in c["expect"].as_object().unwrap() {
            assert_eq!(&got[field], want, "{}.{field}", name(c));
        }
    }
}

#[test]
fn challenge_envelope() {
    for c in cases("challengeEnvelope") {
        let r = decode_challenge_envelope(str_of(&c["envelope"]));
        assert_eq!(r.is_ok(), ok(c), "{}: {:?}", name(c), r.as_ref().err());
        match r {
            Ok(decoded) => assert_eq!(
                serde_json::to_value(&decoded).unwrap(),
                c["expect"],
                "{}",
                name(c)
            ),
            Err(reason) => assert_reason(c, Some(&reason)),
        }
    }
}

fn witness_view(w: &ApprovalWitness) -> Value {
    json!({
        "signerDid": w.signer_did,
        "signerPublicKey": w.signer_public_key,
        "signature": w.signature,
        "sigAlg": w.sig_alg,
    })
}

#[test]
fn signature_envelope() {
    for c in v()["signatureEnvelope"]["encode"].as_array().unwrap() {
        let witness: ApprovalWitness = serde_json::from_value(c["witness"].clone()).unwrap();
        assert_eq!(encode_signature_envelope(&witness), str_of(&c["envelope"]));
    }
    for c in v()["signatureEnvelope"]["decode"].as_array().unwrap() {
        let r = decode_signature_envelope(str_of(&c["envelope"]));
        assert_eq!(r.is_ok(), ok(c), "{}: {:?}", name(c), r.as_ref().err());
        match r {
            Ok(w) => assert_eq!(witness_view(&w), c["witness"], "{}", name(c)),
            Err(reason) => assert_reason(c, Some(&reason)),
        }
    }
    let missing_identity = ApprovalWitness {
        signer_did: None,
        signer_public_key: "key".into(),
        signature: "signature".into(),
        sig_alg: Some("ES256".into()),
        authenticator_data: None,
        client_data_json: None,
    };
    assert!(
        decode_signature_envelope(&encode_signature_envelope(&missing_identity)).is_err(),
        "an archival witness without signerDid must not become a usable offline signature"
    );
}

#[test]
fn sign_challenge() {
    for c in cases("signChallenge") {
        let signer = &c["signer"];
        // ADR 032: `signer.dualKey` signs a dual witness with that dual key.
        let dual = signer["dualKey"].as_str();
        let private_key = match dual {
            Some(id) => OfflineSigningKey::Dual(dual_key(id).1),
            None => OfflineSigningKey::P256(key_from_seed(seed_of(
                str_of(&signer["person"]),
                str_of(&signer["key"]),
            ))),
        };
        let r = sign_challenge_envelope(
            str_of(&c["envelope"]),
            &SignOptions {
                private_key,
                signer_did: str_of(&c["signerDid"]).into(),
                as_of: Some(at(str_of(&c["asOf"]))),
            },
        );
        if dual.is_some() && !ml_dsa_supported() && ok(c) {
            assert_eq!(
                r.as_ref().err().map(String::as_str),
                Some(DUAL_KEY_UNSUPPORTED_REASON),
                "{}",
                name(c)
            );
            continue;
        }
        assert_eq!(r.is_ok(), ok(c), "{}: {:?}", name(c), r.as_ref().err());
        let signed = match r {
            Ok(signed) => signed,
            Err(reason) => {
                assert_reason(c, Some(&reason));
                continue;
            }
        };
        let w = decode_signature_envelope(&signed.envelope).unwrap();
        let expect = &c["expect"];
        assert_eq!(
            w.signer_did.as_deref(),
            Some(str_of(&expect["signerDid"])),
            "{}",
            name(c)
        );
        assert_eq!(
            w.signer_public_key,
            str_of(&expect["signerPublicKey"]),
            "{}",
            name(c)
        );
        assert_eq!(
            w.sig_alg.as_deref(),
            Some(str_of(&expect["sigAlg"])),
            "{}",
            name(c)
        );
        let payload = decode_challenge_envelope(str_of(&c["envelope"]))
            .unwrap()
            .canonical_payload;
        if dual.is_some() {
            // A §4.4.2a dual signature over the challenge's canonical payload, never plain ES256.
            assert_eq!(w.sig_alg.as_deref(), Some(DUAL_SIG_ALG));
            assert!(
                intyga_verify::dual::verify_dual_signature(
                    str_of(&expect["signerPublicKey"]),
                    &payload,
                    &w.signature
                ),
                "{}",
                name(c)
            );
            continue;
        }
        let key = p256::ecdsa::VerifyingKey::from_public_key_der(
            &STANDARD.decode(str_of(&expect["signerPublicKey"])).unwrap(),
        )
        .unwrap();
        let sig =
            p256::ecdsa::Signature::from_slice(&STANDARD.decode(&w.signature).unwrap()).unwrap();
        assert!(key.verify(payload.as_bytes(), &sig).is_ok(), "{}", name(c));
    }
}

#[test]
fn legacy_offline_challenge_can_be_decoded_but_not_newly_signed() {
    let valid = cases("challengeEnvelope")
        .iter()
        .find(|c| name(c) == "valid")
        .unwrap();
    let envelope = str_of(&valid["envelope"]);
    let payload = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(envelope.strip_prefix("DIV1:").unwrap())
            .unwrap(),
    )
    .unwrap();
    let tenant = v()["bundle"]["tenantId"].as_str().unwrap();
    let tenant_field = format!("\"tenantId\":\"{tenant}\",");
    let legacy_payload = payload
        .replace(&tenant_field, "")
        .replace("\"v\":2", "\"v\":1");
    assert_ne!(legacy_payload, payload);
    let legacy_envelope = format!("DIV1:{}", URL_SAFE_NO_PAD.encode(legacy_payload.as_bytes()));
    assert!(decode_challenge_envelope(&legacy_envelope).is_ok());
    let err = sign_challenge_envelope(
        &legacy_envelope,
        &SignOptions {
            private_key: OfflineSigningKey::P256(key_from_seed(seed_of("alice", "offline"))),
            signer_did: "did:intyga:alice".into(),
            as_of: Some(at("2026-10-06T12:00:00.123Z")),
        },
    )
    .unwrap_err();
    assert!(err.contains("legacy DIV v1 challenges"), "{err}");
}

#[test]
fn offline_approval() {
    for c in cases("offlineApproval") {
        let dir = bundle_dir("vectors");
        if let Some(jws) = c["bundleJws"].as_str() {
            std::fs::write(dir.path().join("trust-bundle.jws"), jws).unwrap();
        }
        // ADR 032: a case's own gateway key, and the PQ co-signature files when present.
        if let Some(jwk) = c.get("gatewayJwk") {
            std::fs::write(
                dir.path().join("gateway-key.jwk.json"),
                serde_json::to_string(jwk).unwrap(),
            )
            .unwrap();
        }
        if let Some(pq_signature) = c["pqSignature"].as_str() {
            std::fs::write(dir.path().join("trust-bundle-pq.jws"), pq_signature).unwrap();
        }
        if let Some(pq_jwk) = c.get("gatewayPqJwk") {
            std::fs::write(
                dir.path().join("gateway-pq-key.jwk.json"),
                serde_json::to_string(pq_jwk).unwrap(),
            )
            .unwrap();
        }
        let delegation_dir = if let Some(artifacts) = c["delegationArtifacts"].as_array() {
            let d = dir.path().join("delegations");
            std::fs::create_dir(&d).unwrap();
            for (index, artifact) in artifacts.iter().enumerate() {
                std::fs::write(
                    d.join(format!("00-invalid-{index:02}.json")),
                    serde_json::to_string(artifact).unwrap(),
                )
                .unwrap();
            }
            if let Some(which) = c["delegation"].as_str() {
                std::fs::write(
                    d.join(format!("{which}.json")),
                    serde_json::to_string(&v()["delegations"][which]).unwrap(),
                )
                .unwrap();
            }
            Some(d)
        } else {
            c["delegation"].as_str().map(|which| {
                let d = dir.path().join("delegations");
                std::fs::create_dir(&d).unwrap();
                std::fs::write(
                    d.join(format!("{which}.json")),
                    serde_json::to_string(&v()["delegations"][which]).unwrap(),
                )
                .unwrap();
                d
            })
        };
        let action = OfflineAction {
            target: str_of(&c["action"]["target"]).into(),
            action_type: str_of(&c["action"]["actionType"]).into(),
            display: str_of(&c["action"]["display"]).into(),
            params: c["action"]["params"].clone(),
        };
        let collected = Cell::new(false);
        let requester_did = c["requesterDid"]
            .as_str()
            .unwrap_or_else(|| str_of(&v()["requesterDid"]));
        let mut opts = OfflineApprovalOptions::new(dir.path(), requester_did, |challenge| {
            collected.set(true);
            Ok(c["signers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| match s.get("raw") {
                    Some(raw) => str_of(raw).to_string(),
                    // ADR 032: a dual witness under that dual key's DID. Without the `pq` feature
                    // nothing can sign one, so a placeholder of the right shape stands in; the
                    // verifier must refuse it as unsupported before looking at the bytes.
                    None if s.get("dualKey").is_some() => {
                        let (k, pair) = dual_key(str_of(&s["dualKey"]));
                        let signature = sign_dual_payload(&challenge.canonical_payload, &pair)
                            .map(|(_, signature)| signature)
                            .unwrap_or_else(|_| STANDARD.encode([0u8; 3373]));
                        encode_signature_envelope(&ApprovalWitness {
                            signer_did: Some(str_of(&k["did"]).into()),
                            signer_public_key: str_of(&k["publicKey"]).into(),
                            signature,
                            sig_alg: Some(DUAL_SIG_ALG.into()),
                            authenticator_data: None,
                            client_data_json: None,
                        })
                    }
                    None => {
                        let id = str_of(&s["person"]);
                        let claim = s.get("claimDid").map_or(id, str_of);
                        sig1(id, str_of(&s["key"]), claim, &challenge.canonical_payload)
                    }
                })
                .collect())
        });
        opts.delegation_dir = delegation_dir;
        if c["bufferFailure"].as_bool() == Some(true) {
            let buffer = dir.path().join("not-a-directory");
            std::fs::write(&buffer, "buffer failure").unwrap();
            opts.buffer_dir = Some(buffer);
        }
        opts.as_of = Some(at(str_of(&c["asOf"])));
        opts.warn = Some(Box::new(|_: &str| {}));

        let r = use_offline_approval(&action, &opts);
        if !ml_dsa_supported() && c.get("gatewayPqJwk").is_some() {
            assert_pq_unsupported(c, r.as_ref().err().map(String::as_str));
            continue;
        }
        if !ml_dsa_supported()
            && c["signers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.get("dualKey").is_some())
        {
            // A dual witness is refused as unsupported, never counted.
            let reason = r.as_ref().expect_err(name(c));
            assert!(
                reason.contains(ML_DSA_UNSUPPORTED_REASON),
                "{}: {reason}",
                name(c)
            );
            continue;
        }
        assert_eq!(r.is_ok(), ok(c), "{}: {:?}", name(c), r.as_ref().err());
        if c["bufferFailure"].as_bool() == Some(true) {
            assert!(r.as_ref().unwrap_err().contains("could not buffer"));
            assert_eq!(
                std::fs::read_dir(dir.path().join(".redeemed"))
                    .unwrap()
                    .count(),
                0
            );
        }
        let approval = match r {
            Ok(approval) => approval,
            Err(reason) => {
                assert_reason(c, Some(&reason));
                continue;
            }
        };
        assert!(collected.get());
        let mut signers = approval.signers.clone();
        signers.sort();
        assert_eq!(json!(signers), c["expect"]["signers"], "{}", name(c));
        assert_eq!(
            json!(approval.via_delegation),
            c["expect"]["viaDelegation"],
            "{}",
            name(c)
        );
    }
}

#[test]
fn every_section_is_exercised() {
    // A section added to the vectors without a harness here would otherwise pass by omission.
    let known = [
        "version",
        "generated",
        "note",
        "keyDerivation",
        "people",
        "gatewayJwk",
        "bundle",
        "bundleJws",
        "trustBundle",
        "bundleAnchor",
        "requirementFor",
        "trustAnchorFile",
        "createChallenge",
        "challengeEnvelope",
        "signatureEnvelope",
        "signChallenge",
        "delegations",
        "requesterDid",
        "offlineApproval",
        "dualKeys",
        "dualKeyDerivation",
    ];
    for key in v().as_object().unwrap().keys() {
        assert!(
            known.contains(&key.as_str()),
            "unhandled vector section {key}"
        );
    }
}
