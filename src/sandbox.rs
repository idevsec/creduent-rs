use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

use crate::admission::{
    evaluate_admission, AdmissionDecision, AdmissionRequest, AdmissionResult, ReversibilityClass,
};
use crate::delegation::verify_delegation_chain;
use crate::verify::{assert_safe_target_url, verify_document};

/// Input parameters for host-side `evaluate_sandbox_call` enforcement.
#[derive(Debug, Clone)]
pub struct SandboxCallRequest<'a> {
    pub agent: &'a Value,
    pub expected_agent_id: Option<&'a str>,
    pub tool_name: &'a str,
    pub reversibility_class: Option<&'a str>,
    pub outbound_url: Option<&'a str>,
    pub observed_tools: Option<&'a Value>,
    pub is_registry_bound: bool,
    pub require_dnssec: bool,
    pub has_steward_approval: bool,
    pub delegation_chain: Option<&'a [Value]>,
    pub issuer_keys: Option<&'a HashMap<String, String>>,
}

/// Decision returned by `evaluate_sandbox_call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCallResult {
    pub decision: AdmissionDecision,
    pub ssrf_safe: bool,
    pub safe_url: Option<String>,
    pub admission: AdmissionResult,
}

/// Enforces identity, cross-namespace spoofing, SSRF URL safety, CDT delegation,
/// and deterministic admission gating for sandboxed code execution.
#[must_use = "ignoring sandbox guard decision may allow SSRF or unauthorized side effects"]
pub fn evaluate_sandbox_call(req: &SandboxCallRequest<'_>) -> SandboxCallResult {
    let rev = ReversibilityClass::parse(req.reversibility_class);

    if let Some(expected) = req.expected_agent_id {
        let v = verify_document(req.agent, Some(expected));
        if !v.valid {
            let reason = v
                .reason
                .unwrap_or_else(|| "Agent verification failed".into());
            return SandboxCallResult {
                decision: AdmissionDecision::Deny,
                ssrf_safe: req.outbound_url.is_none(),
                safe_url: None,
                admission: AdmissionResult {
                    decision: AdmissionDecision::Deny,
                    identity_valid: false,
                    tool_schema_valid: false,
                    dnssec_valid: false,
                    delegation_valid: false,
                    reversibility: rev,
                    reason,
                },
            };
        }
    }

    let safe_url = match req.outbound_url {
        Some(raw) => match assert_safe_target_url(raw) {
            Ok(parsed) => Some(parsed.to_string()),
            Err(err) => {
                return SandboxCallResult {
                    decision: AdmissionDecision::Deny,
                    ssrf_safe: false,
                    safe_url: None,
                    admission: AdmissionResult {
                        decision: AdmissionDecision::Deny,
                        identity_valid: true,
                        tool_schema_valid: true,
                        dnssec_valid: false,
                        delegation_valid: true,
                        reversibility: rev,
                        reason: err.to_string(),
                    },
                };
            }
        },
        None => None,
    };

    let delegation_valid = match (req.delegation_chain, req.issuer_keys) {
        (Some(chain), Some(keys)) => {
            Some(verify_delegation_chain(chain, keys, Some(req.tool_name)).is_ok())
        }
        (Some(_), None) => Some(false),
        (None, _) => None,
    };

    let admission = evaluate_admission(&AdmissionRequest {
        agent: req.agent,
        tool_name: req.tool_name,
        reversibility_class: req.reversibility_class,
        observed_tools: req.observed_tools,
        is_registry_bound: req.is_registry_bound,
        require_dnssec: req.require_dnssec,
        has_steward_approval: req.has_steward_approval,
        delegation_valid,
    });

    SandboxCallResult {
        decision: admission.decision,
        ssrf_safe: true,
        safe_url,
        admission,
    }
}

