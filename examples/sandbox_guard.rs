use chrono::Utc;
use creduent::{
    assert_safe_target_url, evaluate_admission, generate_keys, sign_delegation, sign_document,
    sign_pop_header, verify_delegation_chain, verify_document, AdmissionDecision, AdmissionRequest,
};
use serde_json::json;
use std::collections::HashMap;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Verify the calling agent and its CDT delegation before starting a code-execution sandbox.
    let root_kp = generate_keys();
    let worker_kp = generate_keys();

    let worker_manifest = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/sandbox-worker",
            "owner": "https://example.com",
            "public_key": worker_kp.public_key,
            "endpoint": "https://example.com/sandbox",
            "capabilities": ["http_fetch", "write_report"],
            "protocol": "mcp"
        }),
        &worker_kp.private_key,
    )?;

    let verify_res = verify_document(
        &worker_manifest,
        Some("creduent://example.com/sandbox-worker"),
    );
    assert!(verify_res.valid);

    let cdt = sign_delegation(
        "creduent://example.com/orchestrator",
        "creduent://example.com/sandbox-worker",
        &["http_fetch"],
        Some(&["fetch_public_api"]),
        &root_kp.private_key,
        300,
    )?;
    let mut keys = HashMap::new();
    keys.insert(
        "creduent://example.com/orchestrator".to_string(),
        root_kp.public_key.clone(),
    );
    let delegation_ok = verify_delegation_chain(&[cdt], &keys, Some("fetch_public_api")).is_ok();

    // 2. Sandbox host blocks SSRF targets requested by agent-generated code.
    assert!(assert_safe_target_url("https://169.254.169.254/latest/meta-data").is_err());
    let safe_url = assert_safe_target_url("https://api.example.com/v1/docs")?;

    // 3. Deterministic admission gate before executing an action from sandboxed code.
    let read_gate = evaluate_admission(&AdmissionRequest {
        agent: &worker_manifest,
        tool_name: "fetch_public_api",
        reversibility_class: Some("read_only"),
        observed_tools: None,
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_valid: Some(delegation_ok),
    });
    assert_eq!(read_gate.decision, AdmissionDecision::Allow);

    // 4. Host signs an ephemeral PoP header for the outbound API call (sandbox never sees private keys).
    let pop = sign_pop_header(
        "GET",
        safe_url.path(),
        &worker_kp.private_key,
        Utc::now().timestamp(),
    )?;
    println!("Sandbox outbound call allowed: {safe_url} (PoP: {pop})");

    // 5. Irreversible actions generated inside the sandbox require steward approval.
    let write_gate = evaluate_admission(&AdmissionRequest {
        agent: &worker_manifest,
        tool_name: "drop_production_table",
        reversibility_class: Some("irreversible"),
        observed_tools: None,
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_valid: Some(delegation_ok),
    });
    assert_eq!(write_gate.decision, AdmissionDecision::RequireApproval);
    println!("Irreversible sandbox call gated: {:?}", write_gate.decision);
    Ok(())
}
