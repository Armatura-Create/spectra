//! Ephemeral per-session Ed25519 key, request signatures and the report envelope
//! (D4, D22, DESIGN §11.1 and §12.4).
//!
//! What this proves: every request after `claim` and the uploaded report come from
//! whoever holds the key registered at `claim`, and were not altered or replayed.
//! What it does NOT prove: that the key lives inside an authentic SPECTRA binary.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

use crate::jcs::{self, JcsError};

pub const HEADER_TIMESTAMP: &str = "Spectra-Timestamp";
pub const HEADER_NONCE: &str = "Spectra-Nonce";
pub const HEADER_SIGNATURE: &str = "Spectra-Signature";

pub const ENVELOPE_SCHEMA: &str = "spectra.report-envelope/1";
pub const SIGNATURE_ALG: &str = "Ed25519";
pub const CANONICALIZATION: &str = "JCS-RFC8785";

/// Backends must reject requests whose timestamp is further than this from their clock.
/// Clients sign with `local_now + (server_time - local_now_at_receipt)`, never the raw
/// local clock (DESIGN §12.4): player clocks are often minutes or hours off.
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;

const NONCE_BYTES: usize = 16;

#[derive(Debug, Error)]
pub enum SigningError {
    #[error("OS random number generator failed: {0}")]
    Random(getrandom::Error),
    #[error(transparent)]
    Canonicalization(#[from] JcsError),
}

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("malformed base64url value")]
    Encoding,
    #[error("malformed public key")]
    PublicKey,
    #[error("signature does not verify")]
    Signature,
    #[error("unsupported signature algorithm or canonicalization")]
    Unsupported,
    #[error("report was signed with a different key than the one registered at claim")]
    KeyMismatch,
    #[error(transparent)]
    Canonicalization(#[from] JcsError),
}

/// The client's ephemeral key. Exists only in memory; zeroized on drop
/// (`ed25519-dalek` `zeroize` feature). Never handed to the WebView (AGENTS.md §4.8).
pub struct SessionKey(SigningKey);

impl SessionKey {
    pub fn generate() -> Result<Self, SigningError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(SigningError::Random)?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self(key))
    }

    /// Fixed key for published test vectors only.
    #[cfg(test)]
    pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// Signs a request with a fresh random nonce.
    pub fn sign_request(
        &self,
        method: &str,
        path_and_query: &str,
        timestamp: i64,
        body: &[u8],
    ) -> Result<RequestSignature, SigningError> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(SigningError::Random)?;
        Ok(self.sign_request_with_nonce(
            method,
            path_and_query,
            timestamp,
            &B64.encode(nonce),
            body,
        ))
    }

    /// Deterministic variant for tests and test vectors.
    pub fn sign_request_with_nonce(
        &self,
        method: &str,
        path_and_query: &str,
        timestamp: i64,
        nonce: &str,
        body: &[u8],
    ) -> RequestSignature {
        let payload = request_signing_payload(method, path_and_query, timestamp, nonce, body);
        RequestSignature {
            timestamp,
            nonce: nonce.to_owned(),
            signature: B64.encode(self.0.sign(&payload).to_bytes()),
        }
    }

    /// Wraps a report into the signed upload envelope (DESIGN §11.1).
    pub fn sign_report(&self, report: Value) -> Result<ReportEnvelope, SigningError> {
        let canonical = jcs::canonicalize(&report)?;
        Ok(ReportEnvelope {
            envelope: ENVELOPE_SCHEMA.to_owned(),
            signature: ReportSignature {
                alg: SIGNATURE_ALG.to_owned(),
                canonicalization: CANONICALIZATION.to_owned(),
                public_key: self.public_key().to_base64(),
                value: B64.encode(self.0.sign(&canonical).to_bytes()),
            },
            report,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub fn to_base64(&self) -> String {
        B64.encode(self.0.to_bytes())
    }

    pub fn from_base64(value: &str) -> Result<Self, VerifyError> {
        let bytes: [u8; 32] = B64
            .decode(value)
            .map_err(|_| VerifyError::Encoding)?
            .try_into()
            .map_err(|_| VerifyError::PublicKey)?;
        VerifyingKey::from_bytes(&bytes)
            .map(Self)
            .map_err(|_| VerifyError::PublicKey)
    }

    fn verify(&self, message: &[u8], signature_b64: &str) -> Result<(), VerifyError> {
        let bytes = B64
            .decode(signature_b64)
            .map_err(|_| VerifyError::Encoding)?;
        let signature = Signature::from_slice(&bytes).map_err(|_| VerifyError::Signature)?;
        // `verify_strict` rejects malleable and small-order-key signatures.
        self.0
            .verify_strict(message, &signature)
            .map_err(|_| VerifyError::Signature)
    }
}

/// Values of the `Spectra-Timestamp`, `Spectra-Nonce` and `Spectra-Signature` headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSignature {
    pub timestamp: i64,
    pub nonce: String,
    pub signature: String,
}

/// `METHOD \n PATH_AND_QUERY \n TIMESTAMP \n NONCE \n hex(SHA256(body))` (DESIGN §12.4).
pub fn request_signing_payload(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> Vec<u8> {
    format!(
        "{}\n{path_and_query}\n{timestamp}\n{nonce}\n{}",
        method.to_ascii_uppercase(),
        sha256_hex(body)
    )
    .into_bytes()
}

/// Signature check only. Timestamp window and nonce replay are the backend's job
/// (it owns the clock and the nonce store); see [`MAX_CLOCK_SKEW_SECS`].
pub fn verify_request(
    key: &PublicKey,
    method: &str,
    path_and_query: &str,
    signature: &RequestSignature,
    body: &[u8],
) -> Result<(), VerifyError> {
    let payload = request_signing_payload(
        method,
        path_and_query,
        signature.timestamp,
        &signature.nonce,
        body,
    );
    key.verify(&payload, &signature.signature)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReportEnvelope {
    pub envelope: String,
    pub report: Value,
    pub signature: ReportSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReportSignature {
    pub alg: String,
    pub canonicalization: String,
    pub public_key: String,
    pub value: String,
}

impl ReportEnvelope {
    /// Verifies the envelope against the key registered at `claim`.
    pub fn verify(&self, registered_key: &PublicKey) -> Result<(), VerifyError> {
        let sig = &self.signature;
        if self.envelope != ENVELOPE_SCHEMA
            || sig.alg != SIGNATURE_ALG
            || sig.canonicalization != CANONICALIZATION
        {
            return Err(VerifyError::Unsupported);
        }
        if PublicKey::from_base64(&sig.public_key)? != *registered_key {
            return Err(VerifyError::KeyMismatch);
        }
        registered_key.verify(&jcs::canonicalize(&self.report)?, &sig.value)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn payload_format_is_stable() {
        let p = request_signing_payload(
            "put",
            "/v1/sessions/s1/report?x=1",
            1_700_000_000,
            "bm9uY2U",
            b"",
        );
        assert_eq!(
            String::from_utf8(p).unwrap(),
            "PUT\n/v1/sessions/s1/report?x=1\n1700000000\nbm9uY2U\n\
             e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn request_round_trip_and_tampering() {
        let key = SessionKey::generate().unwrap();
        let pk = key.public_key();
        let sig = key
            .sign_request(
                "POST",
                "/v1/sessions/s1/state",
                42,
                br#"{"stage":"history"}"#,
            )
            .unwrap();
        verify_request(
            &pk,
            "POST",
            "/v1/sessions/s1/state",
            &sig,
            br#"{"stage":"history"}"#,
        )
        .unwrap();

        assert!(
            verify_request(
                &pk,
                "POST",
                "/v1/sessions/s1/state",
                &sig,
                br#"{"stage":"x"}"#
            )
            .is_err()
        );
        assert!(
            verify_request(
                &pk,
                "POST",
                "/v1/sessions/s2/state",
                &sig,
                br#"{"stage":"history"}"#
            )
            .is_err()
        );
        let replayed_later = RequestSignature {
            timestamp: 43,
            ..sig.clone()
        };
        assert!(
            verify_request(
                &pk,
                "POST",
                "/v1/sessions/s1/state",
                &replayed_later,
                br#"{"stage":"history"}"#
            )
            .is_err()
        );

        let other = SessionKey::generate().unwrap().public_key();
        assert!(
            verify_request(
                &other,
                "POST",
                "/v1/sessions/s1/state",
                &sig,
                br#"{"stage":"history"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn nonces_are_fresh() {
        let key = SessionKey::generate().unwrap();
        let a = key.sign_request("GET", "/", 1, b"").unwrap();
        let b = key.sign_request("GET", "/", 1, b"").unwrap();
        assert_ne!(a.nonce, b.nonce);
    }

    #[test]
    fn public_key_base64_round_trip() {
        let pk = SessionKey::generate().unwrap().public_key();
        assert_eq!(PublicKey::from_base64(&pk.to_base64()).unwrap(), pk);
        assert!(PublicKey::from_base64("not base64!").is_err());
        assert!(PublicKey::from_base64(&B64.encode([1u8; 31])).is_err());
    }

    #[test]
    fn report_envelope_round_trip_through_json() {
        let key = SessionKey::generate().unwrap();
        let pk = key.public_key();
        let envelope = key
            .sign_report(json!({"schema": "spectra.report/1", "b": [1, 2], "a": "é"}))
            .unwrap();

        // Re-serialized by a backend with different key order and whitespace: still valid.
        let wire = serde_json::to_string_pretty(&envelope).unwrap();
        let received: ReportEnvelope = serde_json::from_str(&wire).unwrap();
        received.verify(&pk).unwrap();
    }

    #[test]
    fn report_envelope_rejects_tampering_and_foreign_keys() {
        let key = SessionKey::generate().unwrap();
        let pk = key.public_key();
        let envelope = key.sign_report(json!({"findings": []})).unwrap();

        let mut tampered = envelope.clone();
        tampered.report = json!({"findings": [], "extra": true});
        assert!(matches!(tampered.verify(&pk), Err(VerifyError::Signature)));

        let other = SessionKey::generate().unwrap().public_key();
        assert!(matches!(
            envelope.verify(&other),
            Err(VerifyError::KeyMismatch)
        ));

        let mut wrong_alg = envelope.clone();
        wrong_alg.signature.alg = "none".into();
        assert!(matches!(
            wrong_alg.verify(&pk),
            Err(VerifyError::Unsupported)
        ));
    }

    /// Regenerates (with `SPECTRA_BLESS=1`) or checks the published vectors that
    /// backend authors use to test their verification code. Ed25519 is
    /// deterministic, so a fixed seed gives fixed signatures.
    #[test]
    fn published_test_vectors_are_up_to_date() {
        let spec = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec");
        let key = SessionKey::from_seed([7u8; 32]);

        let body = br#"{"stage":"history","stage_status":"running","percent":55}"#;
        let sig = key.sign_request_with_nonce(
            "POST",
            "/spectra-api/v1/sessions/s_01JF5X0J8Q/state",
            1797595300,
            "AAECAwQFBgcICQoLDA0ODw",
            body,
        );
        let payload = request_signing_payload(
            "POST",
            "/spectra-api/v1/sessions/s_01JF5X0J8Q/state",
            1797595300,
            &sig.nonce,
            body,
        );
        let request_vector = json!({
            "description": "Ed25519 request signature (DESIGN §12.4). Private seed is public test data: 32 bytes of 0x07.",
            "public_key": key.public_key().to_base64(),
            "method": "POST",
            "path_and_query": "/spectra-api/v1/sessions/s_01JF5X0J8Q/state",
            "body": std::str::from_utf8(body).unwrap(),
            "headers": {
                HEADER_TIMESTAMP: sig.timestamp.to_string(),
                HEADER_NONCE: sig.nonce,
                HEADER_SIGNATURE: sig.signature,
            },
            "signed_payload": String::from_utf8(payload).unwrap(),
        });

        let report: Value = serde_json::from_str(
            &std::fs::read_to_string(spec.join("examples/report.typical.json")).unwrap(),
        )
        .unwrap();
        let envelope = serde_json::to_value(key.sign_report(report).unwrap()).unwrap();

        let files = [
            (
                spec.join("test-vectors/request-signature.json"),
                request_vector,
            ),
            (
                spec.join("examples/report-envelope.test-vector.json"),
                envelope,
            ),
        ];
        for (path, value) in files {
            let rendered = serde_json::to_string_pretty(&value).unwrap() + "\n";
            if std::env::var_os("SPECTRA_BLESS").is_some() {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, rendered).unwrap();
            } else {
                assert_eq!(
                    std::fs::read_to_string(&path).ok(),
                    Some(rendered),
                    "{} is stale",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn floats_cannot_be_signed() {
        let key = SessionKey::generate().unwrap();
        assert!(matches!(
            key.sign_report(json!({"x": 0.5})),
            Err(SigningError::Canonicalization(_))
        ));
    }
}
