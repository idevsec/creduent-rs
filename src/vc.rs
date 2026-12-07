use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::crypto::{sign_document, verify_signature};
use crate::did::agent_to_did;
use crate::error::Result;

pub const W3C_VC_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";

/// Result returned by `verify_verifiable_credential`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcVerifyResult {
    pub valid: bool,
    pub issuer: String,
    pub subject_id: String,
    pub reason: String,
}

/// Exports a Creduent attestation or third-party endorsement into a
/// W3C Verifiable Credential v2.0 JSON-LD document (`CREDUENT-011`).
pub fn export_verifiable_credential(
    record: &Value,
    issuer_private_key: Option<&str>,
    status_list_base_url: Option<&str>,
) -> Result<Value> {
    let agent_id = record
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let is_endorsement = record.get("attester_id").and_then(|v| v.as_str()).is_some();
    let raw_issuer = if is_endorsement {
        record
            .get("attester_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
    } else {
        record
            .get("issuer")
            .and_then(|v| v.as_str())
            .unwrap_or("creduent://creduent/registry")
    };

    let issuer_did = if raw_issuer.contains("://") {
        agent_to_did(raw_issuer, "creduent").unwrap_or_else(|_| raw_issuer.to_string())
    } else {
        raw_issuer.to_string()
    };
    let subject_did = if agent_id.contains("://") {
        agent_to_did(agent_id, "creduent").unwrap_or_else(|_| agent_id.to_string())
    } else {
        agent_id.to_string()
    };
    let cred_type = if is_endorsement {
        "CreduentEndorsementCredential"
    } else {
        "CreduentAgentCredential"
    };

    let mut subject = Map::new();
    subject.insert("id".to_string(), Value::String(subject_did));
    subject.insert("agent_id".to_string(), Value::String(agent_id.to_string()));
    for field in [
        "domain",
        "level",
        "public_key",
        "capabilities",
        "owner",
        "endpoint",
        "claim_type",
        "claims",
        "evidence_url",
        "attester_public_key",
    ] {
        if let Some(val) = record.get(field) {
            if !val.is_null() {
                subject.insert(field.to_string(), val.clone());
            }
        }
    }

    let mut vc = Map::new();
    vc.insert("@context".to_string(), json!([W3C_VC_V2_CONTEXT]));
    vc.insert(
        "type".to_string(),
        json!(["VerifiableCredential", cred_type]),
    );
    vc.insert("issuer".to_string(), Value::String(issuer_did.clone()));
    vc.insert("credentialSubject".to_string(), Value::Object(subject));

    if let Some(vf) = record.get("issued_at").filter(|v| !v.is_null()) {
        vc.insert("validFrom".to_string(), vf.clone());
    }
    if let Some(vu) = record.get("expires_at").filter(|v| !v.is_null()) {
        vc.insert("validUntil".to_string(), vu.clone());
    }

    if let Some(sl) = record.get("status_list").and_then(|v| v.as_object()) {
        if let (Some(id), Some(idx)) = (sl.get("id").and_then(|v| v.as_str()), sl.get("index")) {
            let base = status_list_base_url
                .unwrap_or("https://creduent.idevsec.com")
                .trim_end_matches('/');
            let sl_url = sl
                .get("url")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("{base}/statuslist/{id}"));
            vc.insert(
                "credentialStatus".to_string(),
                json!({
                    "id": format!("{sl_url}#{idx}"),
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": "revocation",
                    "statusListIndex": idx.to_string(),
                    "statusListCredential": sl_url,
                }),
            );
        }
    }

    let mut vc_val = Value::Object(vc);
    if let Some(priv_key) = issuer_private_key {
        let signed = sign_document(&vc_val, priv_key)?;
        let sig_b64 = signed
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let sig_raw = B64.decode(sig_b64).unwrap_or_default();
        let proof_val = format!("u{}", URL_SAFE_NO_PAD.encode(sig_raw));
        vc_val["proof"] = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": format!("{issuer_did}#key-1"),
            "proofPurpose": "assertionMethod",
            "created": Utc::now().to_rfc3339(),
            "proofValue": proof_val,
        });
    } else if let Some(sig) = record.get("signature").filter(|v| !v.is_null()) {
        vc_val["evidence"] = json!([{
            "type": "CreduentNativeSignature",
            "signature": sig,
        }]);
    }

    Ok(vc_val)
}

/// Verifies a W3C VC v2.0 document's `@context`, `validUntil`, and `eddsa-jcs-2022` proof.
#[must_use = "ignoring Verifiable Credential verification result may trust forged credentials"]
pub fn verify_verifiable_credential(vc: &Value, issuer_public_key: &str) -> VcVerifyResult {
    let issuer = vc
        .get("issuer")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let subject_id = vc
        .get("credentialSubject")
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let fail = |reason: &str| VcVerifyResult {
        valid: false,
        issuer: issuer.clone(),
        subject_id: subject_id.clone(),
        reason: reason.to_string(),
    };

    let has_ctx = vc
        .get("@context")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().any(|x| x.as_str() == Some(W3C_VC_V2_CONTEXT)))
        .unwrap_or(false);
    if !has_ctx {
        return fail("Missing W3C VC v2 @context");
    }

    if !issuer_public_key.starts_with("ed25519:") {
        return fail("issuer_public_key must use 'ed25519:<base64>' format");
    }

    let Some(vu) = vc
        .get("validUntil")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return fail("Missing validUntil timestamp");
    };
    let Ok(dt) = DateTime::parse_from_rfc3339(vu) else {
        return fail("Invalid validUntil timestamp");
    };
    if dt.with_timezone(&Utc) <= Utc::now() {
        return fail("Verifiable Credential validUntil is expired");
    }

    let Some(proof_val) = vc
        .get("proof")
        .and_then(|v| v.get("proofValue"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return fail("Missing DataIntegrityProof proofValue");
    };

    let sig_b64 = if let Some(rest) = proof_val.strip_prefix('u') {
        let Ok(raw) = URL_SAFE_NO_PAD.decode(rest.trim_end_matches('=')) else {
            return fail("Invalid multibase u proofValue");
        };
        B64.encode(raw)
    } else {
        proof_val
            .strip_prefix("ed25519:")
            .unwrap_or(proof_val)
            .to_string()
    };

    let mut body = vc.clone();
    if let Some(obj) = body.as_object_mut() {
        obj.remove("proof");
    }
    if !verify_signature(&body, &sig_b64, issuer_public_key) {
        return fail("Invalid eddsa-jcs-2022 proof signature");
    }

    VcVerifyResult {
        valid: true,
        issuer,
        subject_id,
        reason: "ok".to_string(),
    }
}
