//! ADR 032 dual offline keys outside the shared vectors: the two-block PEM file, its refusals, the
//! registration proof of possession, and (with the `pq` feature) key generation and the seed-only
//! and seed + expanded PKCS#8 forms. Runs with and without the feature.

mod common;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::*;
use intyga_sdk::{
    decode_signature_envelope, offline_signing_key_proof, offline_signing_key_proof_message,
    sign_challenge_envelope, DualPrivateKey, OfflineSigningKey, SignOptions, DUAL_KEY_PEM_REASON,
    DUAL_KEY_UNSUPPORTED_REASON,
};
use intyga_verify::dual::{ml_dsa_supported, verify_dual_signature, DUAL_SIG_ALG};
use p256::ecdsa::signature::Verifier;
use p256::pkcs8::{DecodePublicKey, EncodePrivateKey, LineEnding};
use sha2::{Digest, Sha256};

/// The vectors' dual signing case: an envelope that is still open at its `asOf`.
fn dual_case() -> &'static serde_json::Value {
    v()["signChallenge"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["signer"]["dualKey"].is_string())
        .expect("a dual signChallenge vector")
}

fn sign_with(key: OfflineSigningKey) -> Result<intyga_sdk::SignedChallenge, String> {
    let c = dual_case();
    sign_challenge_envelope(
        str_of(&c["envelope"]),
        &SignOptions {
            private_key: key,
            signer_did: str_of(&c["signerDid"]).into(),
            as_of: Some(at(str_of(&c["asOf"]))),
        },
    )
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// The vectors' first dual key as its two PEM blocks (P-256 PKCS#8, seed-only ML-DSA-65 PKCS#8 DER)
/// and its published public key.
fn dual_parts() -> (String, Vec<u8>, String) {
    let (id, k) = v()["dualKeys"].as_object().unwrap().iter().next().unwrap();
    let xi: [u8; 32] = Sha256::digest(str_of(&k["mlDsaSeed"]).as_bytes()).into();
    let p256 = key_from_seed(str_of(&k["p256Seed"]));
    let pair = DualPrivateKey::from_ml_dsa_seed(p256.clone(), xi);
    assert_eq!(
        pair.ml_dsa_pkcs8().len(),
        54,
        "{id}: seed-only PKCS#8 is 54 bytes"
    );
    (
        p256.to_pkcs8_pem(LineEnding::LF).unwrap().to_string(),
        pair.ml_dsa_pkcs8().to_vec(),
        str_of(&k["publicKey"]).to_string(),
    )
}

/// The dual key file: two PRIVATE KEY blocks, P-256 first.
fn dual_pem() -> (String, String) {
    let (ec, ml, public_key) = dual_parts();
    (format!("{ec}{}", pem("PRIVATE KEY", &ml)), public_key)
}

#[test]
fn a_multi_block_pem_that_is_not_a_dual_key_file_is_refused() {
    let (ec, ml, _) = dual_parts();
    // Three PRIVATE KEY blocks, and a pair whose second block is not a PRIVATE KEY: refused before
    // any support check, so the same text with and without the `pq` feature.
    for bad in [
        format!("{ec}{}{ec}", pem("PRIVATE KEY", &ml)),
        format!("{ec}{}", pem("PUBLIC KEY", &ml)),
        format!("{}{ec}", pem("ML DSA PRIVATE KEY", &ml)),
    ] {
        let got = sign_with(OfflineSigningKey::Pem(bad.clone())).map(|_| ());
        assert_eq!(got, Err(DUAL_KEY_PEM_REASON.to_string()), "{bad}");
    }
}

#[test]
fn a_dual_key_file_signs_a_dual_witness_or_is_refused_as_unsupported() {
    let (text, public_key) = dual_pem();
    for key in [
        OfflineSigningKey::Pem(text.clone()),
        OfflineSigningKey::Der(text.clone().into_bytes()),
    ] {
        match sign_with(key) {
            Ok(signed) => {
                assert!(ml_dsa_supported());
                let w = decode_signature_envelope(&signed.envelope).unwrap();
                assert_eq!(w.sig_alg.as_deref(), Some(DUAL_SIG_ALG));
                assert_eq!(w.signer_public_key, public_key);
                assert!(verify_dual_signature(
                    &public_key,
                    &signed.challenge.canonical_payload,
                    &w.signature
                ));
            }
            Err(reason) => {
                assert!(!ml_dsa_supported(), "{reason}");
                assert_eq!(reason, DUAL_KEY_UNSUPPORTED_REASON);
            }
        }
    }
}

#[test]
fn proof_of_possession_for_both_key_kinds() {
    let did = "did:intyga:alice";
    let message = offline_signing_key_proof_message(did);
    assert_eq!(message, "intyga-offline-signing-key:v1:did:intyga:alice");

    let key = key_from_seed(seed_of("alice", "offline"));
    let proof = offline_signing_key_proof(&OfflineSigningKey::P256(key.clone()), did).unwrap();
    assert_eq!(proof.algorithm, "ES256");
    assert_eq!(proof.public_key, spki_of(&key));
    let verifying = p256::ecdsa::VerifyingKey::from_public_key_der(
        &STANDARD.decode(&proof.public_key).unwrap(),
    )
    .unwrap();
    let der =
        p256::ecdsa::DerSignature::from_bytes(&STANDARD.decode(&proof.proof).unwrap()).unwrap();
    assert!(verifying.verify(message.as_bytes(), &der).is_ok());

    let (text, public_key) = dual_pem();
    match offline_signing_key_proof(&OfflineSigningKey::Pem(text), did) {
        Ok(proof) => {
            assert_eq!(proof.algorithm, DUAL_SIG_ALG);
            assert_eq!(proof.public_key, public_key);
            assert!(verify_dual_signature(&public_key, &message, &proof.proof));
        }
        Err(reason) => {
            assert!(!ml_dsa_supported());
            assert_eq!(reason, DUAL_KEY_UNSUPPORTED_REASON);
        }
    }
}

#[test]
fn a_dual_key_never_signs_plain_es256() {
    let (text, _) = dual_pem();
    let k = v()["dualKeys"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    let xi: [u8; 32] = Sha256::digest(str_of(&k["mlDsaSeed"]).as_bytes()).into();
    let pair = DualPrivateKey::from_ml_dsa_seed(key_from_seed(str_of(&k["p256Seed"])), xi);
    // Execution evidence is ES256 only (DEWP §4.7): a dual key is refused, never split.
    assert!(intyga_sdk::sign_execution_evidence("{}", &OfflineSigningKey::Dual(pair)).is_err());
    assert!(intyga_sdk::sign_execution_evidence("{}", &OfflineSigningKey::Pem(text)).is_err());
}

#[cfg(feature = "pq")]
mod with_ml_dsa {
    use super::*;
    use aws_lc_rs::encoding::AsRawBytes;
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
    use intyga_sdk::sign_dual_payload;

    /// DER `tag ‖ length ‖ body`, definite length.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend_from_slice(&[0x81, n as u8]),
            n => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(body);
        out
    }

    /// RFC 9881 `both`: SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }.
    fn both_form(xi: &[u8; 32], expanded: &[u8]) -> Vec<u8> {
        let choice = tlv(0x30, &[tlv(0x04, xi), tlv(0x04, expanded)].concat());
        let algorithm = [
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ];
        tlv(
            0x30,
            &[&[0x02, 0x01, 0x00][..], &algorithm, &tlv(0x04, &choice)].concat(),
        )
    }

    #[test]
    fn seed_only_and_seed_plus_expanded_are_one_key() {
        let k = v()["dualKeys"]
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap();
        let xi: [u8; 32] = Sha256::digest(str_of(&k["mlDsaSeed"]).as_bytes()).into();
        let p256 = key_from_seed(str_of(&k["p256Seed"]));
        let expanded = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &xi)
            .unwrap()
            .private_key()
            .as_raw_bytes()
            .unwrap()
            .as_ref()
            .to_vec();
        assert_eq!(expanded.len(), 4032);
        let both = DualPrivateKey::new(p256.clone(), both_form(&xi, &expanded));
        let (public_key, signature) = sign_dual_payload("{\"a\":1}", &both).unwrap();
        assert_eq!(public_key, str_of(&k["publicKey"]));
        assert!(verify_dual_signature(&public_key, "{\"a\":1}", &signature));
        // A seed and an expanded key that disagree are refused, never resolved either way.
        let mut other = xi;
        other[0] ^= 1;
        let mismatched = DualPrivateKey::new(p256, both_form(&other, &expanded));
        assert_eq!(
            sign_dual_payload("{}", &mismatched).map(|_| ()),
            Err(DUAL_KEY_PEM_REASON.to_string())
        );
    }

    #[test]
    fn a_generated_dual_key_round_trips_through_its_pem() {
        let (private_pem, public_key) = intyga_sdk::generate_dual_offline_key().unwrap();
        assert_eq!(
            private_pem.matches("-----BEGIN PRIVATE KEY-----").count(),
            2
        );
        assert_eq!(STANDARD.decode(&public_key).unwrap().len(), 2065);
        let signed = sign_with(OfflineSigningKey::Pem(private_pem)).unwrap();
        let w = decode_signature_envelope(&signed.envelope).unwrap();
        assert_eq!(w.signer_public_key, public_key);
        assert!(verify_dual_signature(
            &public_key,
            &signed.challenge.canonical_payload,
            &w.signature
        ));
    }
}
