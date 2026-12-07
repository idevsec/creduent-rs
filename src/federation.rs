use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

use crate::crypto::verify_signature;
use crate::verify::assert_safe_target_url;

pub const DEFAULT_ROOT_REGISTRY_ID: &str = "creduent://creduent/registry";

/// Input parameters for `CREDUENT-005` 2-hop federated attestation verification.
#[derive(Debug, Clone)]
pub struct FederatedVerifyRequest<'a> {
    pub agent_attestation: &'a Value,
    pub node_metadata: &'a Value,
    pub root_public_key: Option<&'a str>,
    pub expected_root_registry_id: Option<&'a str>,
    pub trusted_node_keys: Option<&'a [String]>,
}

/// Result returned by `verify_federated_attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedVerifyResult {
    pub valid: bool,
    pub agent_id: String,
    pub issuer: String,
    pub role: String,
    pub trust_mode: String,
    pub reason: String,
}

fn is_future_iso8601(ts: Option<&str>) -> bool {
    let Some(raw) = ts.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Ok(dt) = DateTime::parse_from_rfc3339(raw) else {
        return false;
    };
    dt.with_timezone(&Utc) > Utc::now()
}

fn extract_agent_namespace(agent_id: &str) -> String {
    let trimmed = agent_id.trim();
    if let Some((_, rest)) = trimmed.split_once("://") {
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        String::new()
    }
}

/// Verifies a `CREDUENT-005` 2-hop Parent-and-Child trust chain:
/// Root Registry -> Node Registry (`root_attestation`) -> Agent Attestation.
#[must_use = "ignoring federated attestation result may accept forged or expired credentials"]
pub fn verify_federated_attestation(req: &FederatedVerifyRequest<'_>) -> FederatedVerifyResult {
    let agent_id = req
        .agent_attestation
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let issuer = req
        .agent_attestation
        .get("issuer")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let registry_id = req
        .node_metadata
        .get("registry_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let role = req
        .node_metadata
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let node_pubkey = req
        .node_metadata
        .get("public_key")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let expected_root = req
        .expected_root_registry_id
        .unwrap_or(DEFAULT_ROOT_REGISTRY_ID);

    let fail = |reason: &str, trust_mode: &str| FederatedVerifyResult {
        valid: false,
        agent_id: agent_id.clone(),
        issuer: issuer.clone(),
        role: role.clone(),
        trust_mode: trust_mode.to_string(),
        reason: reason.to_string(),
    };

    if agent_id.is_empty() || issuer.is_empty() || registry_id.is_empty() {
        return fail("Missing agent_id, issuer, or registry_id", "rejected");
    }
    if issuer != registry_id {
        return fail(
            &format!("Issuer '{issuer}' does not match node registry_id '{registry_id}'"),
            "rejected",
        );
    }
    if !node_pubkey.starts_with("ed25519:") {
        return fail(
            "Node public_key must use 'ed25519:<base64>' format",
            "rejected",
        );
    }
    if let Some(endpoint) = req.node_metadata.get("endpoint").and_then(|v| v.as_str()) {
        if let Err(err) = assert_safe_target_url(endpoint) {
            return fail(&err.to_string(), "rejected");
        }
    }

    let allowlist: HashSet<&str> = req
        .trusted_node_keys
        .map(|k| k.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let trust_mode = match role.as_str() {
        "root" => {
            if allowlist.contains(node_pubkey) {
                "allowlist"
            } else if req.root_public_key == Some(node_pubkey) {
                "root"
            } else {
                return fail(
                    "Root registry public_key does not match expected root_public_key",
                    "rejected",
                );
            }
        }
        "node" => {
            if allowlist.contains(node_pubkey) {
                "allowlist"
            } else {
                let Some(root_pk) = req.root_public_key else {
                    return fail(
                        "root_public_key is required to verify a federated node",
                        "rejected",
                    );
                };
                let Some(root_att) = req.node_metadata.get("root_attestation") else {
                    return fail("Missing root_attestation on node metadata", "rejected");
                };
                if root_att.get("issuer").and_then(|v| v.as_str()) != Some(expected_root) {
                    return fail(
                        "root_attestation issuer does not match expected Root Registry",
                        "rejected",
                    );
                }
                if root_att.get("registry_id").and_then(|v| v.as_str())
                    != Some(registry_id.as_str())
                {
                    return fail("root_attestation registry_id mismatch", "rejected");
                }
                if root_att.get("public_key").and_then(|v| v.as_str()) != Some(node_pubkey) {
                    return fail("root_attestation public_key mismatch", "rejected");
                }
                if !is_future_iso8601(root_att.get("expires_at").and_then(|v| v.as_str())) {
                    return fail(
                        "root_attestation is expired or has invalid expires_at",
                        "rejected",
                    );
                }
                let root_sig = root_att
                    .get("signature")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !verify_signature(root_att, root_sig, root_pk) {
                    return fail("Invalid root_attestation signature", "rejected");
                }
                if let Some(arr) = root_att.get("namespaces").and_then(|v| v.as_array()) {
                    if !arr.is_empty() {
                        let ns = extract_agent_namespace(&agent_id);
                        let allowed: HashSet<String> = arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .map(|s| s.to_ascii_lowercase())
                            .collect();
                        if !allowed.contains(&ns) {
                            return fail(
                                &format!(
                                    "Agent namespace '{ns}' is not authorized by node namespaces"
                                ),
                                "rejected",
                            );
                        }
                    }
                }
                "federated_root"
            }
        }
        _ => return fail(&format!("Unsupported registry role '{role}'"), "rejected"),
    };

    if !is_future_iso8601(
        req.agent_attestation
            .get("expires_at")
            .and_then(|v| v.as_str()),
    ) {
        return fail(
            "Agent attestation is expired or has invalid expires_at",
            trust_mode,
        );
    }

    let agent_sig = req
        .agent_attestation
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !verify_signature(req.agent_attestation, agent_sig, node_pubkey) {
        return fail("Invalid agent attestation signature", trust_mode);
    }

    FederatedVerifyResult {
        valid: true,
        agent_id,
        issuer,
        role,
        trust_mode: trust_mode.to_string(),
        reason: "ok".to_string(),
    }
}

/// Fetches `/.well-known/creduent-registry.json` after SSRF URL validation.
#[cfg(feature = "http")]
pub async fn fetch_registry_metadata(registry_url: &str) -> crate::error::Result<Value> {
    let safe = assert_safe_target_url(registry_url)?;
    let url = format!(
        "{}/.well-known/creduent-registry.json",
        safe.as_str().trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(crate::error::CreduentError::AgentNotFound(format!(
            "HTTP {}",
            resp.status()
        )));
    }
    Ok(resp.json::<Value>().await?)
}

/// Input parameters for signing a `CREDUENT-005` third-party endorsement.
#[derive(Debug, Clone)]
pub struct ThirdPartyAttestationRequest<'a> {
    pub agent_id: &'a str,
    pub attester_id: &'a str,
    pub attester_public_key: &'a str,
    pub attester_private_key: &'a str,
    pub claim_type: &'a str,
    pub claims: &'a Value,
    pub evidence_url: Option<&'a str>,
    pub ttl_days: i64,
}

/// Input parameters for verifying a `CREDUENT-005` third-party endorsement.
#[derive(Debug, Clone)]
pub struct VerifyThirdPartyRequest<'a> {
    pub endorsement: &'a Value,
    pub expected_agent_id: Option<&'a str>,
    pub required_claim_type: Option<&'a str>,
    pub trusted_attester_keys: Option<&'a [String]>,
}

/// Result returned by `verify_third_party_attestation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThirdPartyVerifyResult {
    pub valid: bool,
    pub agent_id: String,
    pub attester_id: String,
    pub claim_type: String,
    pub reason: String,
}

/// Signs a `CREDUENT-005` third-party endorsement bound to an `agent_id`.
pub fn sign_third_party_attestation(
    req: &ThirdPartyAttestationRequest<'_>,
) -> crate::error::Result<Value> {
    if let Some(ev) = req.evidence_url {
        assert_safe_target_url(ev)?;
    }
    let now = Utc::now();
    let expires = now + chrono::Duration::days(req.ttl_days.max(1));
    let mut payload = serde_json::json!({
        "version": "1.0",
        "agent_id": req.agent_id,
        "attester_id": req.attester_id,
        "attester_public_key": req.attester_public_key,
        "claim_type": req.claim_type,
        "claims": req.claims,
        "issued_at": now.to_rfc3339(),
        "expires_at": expires.to_rfc3339(),
    });
    if let Some(ev) = req.evidence_url {
        payload["evidence_url"] = Value::String(ev.to_string());
    }
    crate::crypto::sign_document(&payload, req.attester_private_key)
}

/// Verifies a `CREDUENT-005` third-party endorsement signature, expiry, and bindings.
#[must_use = "ignoring third-party attestation result may trust unverified claims"]
pub fn verify_third_party_attestation(req: &VerifyThirdPartyRequest<'_>) -> ThirdPartyVerifyResult {
    let agent_id = req
        .endorsement
        .get("agent_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let attester_id = req
        .endorsement
        .get("attester_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let claim_type = req
        .endorsement
        .get("claim_type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let attester_pub = req
        .endorsement
        .get("attester_public_key")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let fail = |reason: &str| ThirdPartyVerifyResult {
        valid: false,
        agent_id: agent_id.clone(),
        attester_id: attester_id.clone(),
        claim_type: claim_type.clone(),
        reason: reason.to_string(),
    };

    if agent_id.is_empty() || attester_id.is_empty() || claim_type.is_empty() {
        return fail("Missing agent_id, attester_id, or claim_type");
    }
    if let Some(exp_agent) = req.expected_agent_id {
        if agent_id != exp_agent {
            return fail(&format!(
                "Endorsement agent_id '{agent_id}' does not match '{exp_agent}'"
            ));
        }
    }
    if let Some(req_claim) = req.required_claim_type {
        if claim_type != req_claim {
            return fail(&format!(
                "Endorsement claim_type '{claim_type}' does not match '{req_claim}'"
            ));
        }
    }
    if let Some(trusted) = req.trusted_attester_keys {
        if !trusted.iter().any(|k| k == attester_pub) {
            return fail("Attester public key is not in trusted_attester_keys");
        }
    }
    if let Some(ev) = req.endorsement.get("evidence_url").and_then(|v| v.as_str()) {
        if let Err(err) = assert_safe_target_url(ev) {
            return fail(&err.to_string());
        }
    }
    if !is_future_iso8601(req.endorsement.get("expires_at").and_then(|v| v.as_str())) {
        return fail("Endorsement is expired or has invalid expires_at");
    }
    let sig = req
        .endorsement
        .get("signature")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !verify_signature(req.endorsement, sig, attester_pub) {
        return fail("Invalid third-party attestation signature");
    }

    ThirdPartyVerifyResult {
        valid: true,
        agent_id,
        attester_id,
        claim_type,
        reason: "ok".to_string(),
    }
}
