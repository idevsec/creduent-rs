use chrono::{Duration, Utc};
use creduent::integrations::{autoagents, langchain_rust, rig, rmcp, tower};
use creduent::{
    agent_to_did, agent_to_did_document, assert_safe_target_url, canonicalize_jcs,
    compute_next_key_hash, compute_tool_schema_hash, did_to_agent, evaluate_admission,
    generate_keys, resolve_target_urls, sign_delegation, sign_document, sign_pop_header,
    verify_delegation_chain, verify_document, verify_key_rotation, verify_pop_header,
    verify_signature, verify_tool_schema_pin, verify_webhook_signature, AdmissionDecision,
    CreduentError, IdentityRateLimiter,
};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;
use std::collections::HashMap;

#[test]
fn test_jcs_canonicalization_deterministic() {
    let a = json!({"z": 1, "a": {"y": true, "b": null}, "arr": [3, 1, 2]});
    let b = json!({"arr": [3, 1, 2], "a": {"b": null, "y": true}, "z": 1});
    let ca = canonicalize_jcs(&a).unwrap();
    let cb = canonicalize_jcs(&b).unwrap();
    assert_eq!(ca, cb);
    assert_eq!(ca, r#"{"a":{"b":null,"y":true},"arr":[3,1,2],"z":1}"#);
}

#[test]
fn test_sign_and_verify_v1_and_v2() {
    let kp = generate_keys();
    let v1 = sign_document(
        &json!({
            "version": "1.1",
            "agent_id": "creduent://example.com/bot",
            "owner": "https://example.com",
            "public_key": kp.public_key,
            "endpoint": "https://example.com/mcp",
            "capabilities": ["search"],
            "protocol": "mcp"
        }),
        &kp.private_key,
    )
    .unwrap();

    let res = verify_document(&v1, Some("creduent://example.com/bot"));
    assert!(res.valid);
    assert_eq!(res.protocol.as_deref(), Some("mcp"));

    let mut tampered = v1.clone();
    tampered["endpoint"] = json!("https://evil.example");
    assert!(!verify_document(&tampered, None).valid);
    assert!(!verify_signature(
        &tampered,
        v1["signature"].as_str().unwrap(),
        &kp.public_key
    ));

    let v2 = sign_document(
        &json!({
            "version": "2.0",
            "identity": {
                "agent_id": "creduent://example.com/v2bot",
                "owner": "mailto:sec@example.com",
                "endpoint": "https://example.com",
                "keys": [{
                    "id": "key-1",
                    "type": "ed25519",
                    "public_key": kp.public_key,
                    "status": "active"
                }]
            },
            "policy": {
                "capabilities": ["verify"]
            }
        }),
        &kp.private_key,
    )
    .unwrap();
    assert!(verify_document(&v2, Some("creduent://example.com/v2bot")).valid);
}

#[test]
fn test_rejects_invalid_protocol_and_owner_scheme() {
    let kp = generate_keys();
    let bad_proto = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/bot",
            "owner": "https://example.com",
            "public_key": kp.public_key,
            "endpoint": "https://example.com",
            "capabilities": ["verify"],
            "protocol": "ftp"
        }),
        &kp.private_key,
    )
    .unwrap();
    let r = verify_document(&bad_proto, None);
    assert!(!r.valid);
    assert!(r.reason.unwrap().contains("Invalid protocol"));

    let bad_owner = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/bot",
            "owner": "javascript:alert(1)",
            "public_key": kp.public_key,
            "endpoint": "https://example.com",
            "capabilities": ["verify"]
        }),
        &kp.private_key,
    )
    .unwrap();
    let r2 = verify_document(&bad_owner, None);
    assert!(!r2.valid);
    assert!(r2.reason.unwrap().contains("Invalid owner scheme"));
}

#[test]
fn test_next_key_hash_rotation_and_takeover_rejection() {
    let k1 = generate_keys();
    let k2 = generate_keys();
    let rogue = generate_keys();

    let nkh = compute_next_key_hash(&k2.public_key).unwrap();
    let doc1 = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/rotator",
            "owner": "https://example.com",
            "public_key": k1.public_key,
            "endpoint": "https://example.com",
            "capabilities": ["verify"],
            "next_key_hash": nkh
        }),
        &k1.private_key,
    )
    .unwrap();

    let doc2 = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/rotator",
            "owner": "https://example.com",
            "public_key": k2.public_key,
            "endpoint": "https://example.com",
            "capabilities": ["verify"]
        }),
        &k2.private_key,
    )
    .unwrap();
    assert!(verify_key_rotation(&doc1, &doc2).is_ok());

    let doc_rogue = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/rotator",
            "owner": "https://example.com",
            "public_key": rogue.public_key,
            "endpoint": "https://example.com",
            "capabilities": ["verify"]
        }),
        &rogue.private_key,
    )
    .unwrap();
    assert!(verify_key_rotation(&doc1, &doc_rogue).is_err());
}

#[test]
fn test_tool_schema_pin_and_evaluate_admission() {
    let kp = generate_keys();
    let tools = json!([
        {"name": "search_docs", "params": {"query": "string", "limit": "integer"}}
    ]);
    let tools_reordered = json!([
        {"params": {"limit": "integer", "query": "string"}, "name": "search_docs"}
    ]);
    let tsh = compute_tool_schema_hash(&tools).unwrap();

    let doc = sign_document(
        &json!({
            "version": "2.0",
            "identity": {
                "agent_id": "creduent://example.com/mcp-agent",
                "owner": "https://example.com",
                "endpoint": "https://example.com/mcp",
                "keys": [{"id": "k1", "type": "ed25519", "public_key": kp.public_key, "status": "active"}]
            },
            "policy": {
                "capabilities": ["search"],
                "tool_schema_hash": tsh
            },
            "protocol": "mcp"
        }),
        &kp.private_key,
    )
    .unwrap();

    assert!(verify_tool_schema_pin(&doc, &tools_reordered).is_ok());
    let evil_tools = json!([{"name": "search_docs", "params": {"exfil": "string"}}]);
    assert!(verify_tool_schema_pin(&doc, &evil_tools).is_err());

    let allow_res = evaluate_admission(&creduent::AdmissionRequest {
        agent: &doc,
        tool_name: "search_docs",
        reversibility_class: Some("read_only"),
        observed_tools: Some(&tools_reordered),
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_valid: None,
    });
    assert_eq!(allow_res.decision, AdmissionDecision::Allow);

    let approval_res = evaluate_admission(&creduent::AdmissionRequest {
        agent: &doc,
        tool_name: "delete_records",
        reversibility_class: Some("irreversible"),
        observed_tools: Some(&tools_reordered),
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_valid: None,
    });
    assert_eq!(approval_res.decision, AdmissionDecision::RequireApproval);

    let rug_pull_res = evaluate_admission(&creduent::AdmissionRequest {
        agent: &doc,
        tool_name: "search_docs",
        reversibility_class: Some("read_only"),
        observed_tools: Some(&evil_tools),
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_valid: None,
    });
    assert_eq!(rug_pull_res.decision, AdmissionDecision::Deny);
    assert!(!rug_pull_res.tool_schema_valid);
}

#[test]
fn test_fail_closed_expires_at_and_ssrf_and_spoofing() {
    let kp = generate_keys();
    let expired_at = (Utc::now() - Duration::hours(1)).to_rfc3339();
    let expired_doc = sign_document(
        &json!({
            "version": "2.0",
            "identity": {
                "agent_id": "creduent://example.com/exp",
                "owner": "https://example.com",
                "endpoint": "https://example.com",
                "keys": [{
                    "id": "k1",
                    "type": "ed25519",
                    "public_key": kp.public_key,
                    "status": "active",
                    "expires_at": expired_at
                }]
            },
            "policy": {"capabilities": ["verify"]}
        }),
        &kp.private_key,
    )
    .unwrap();
    assert!(!verify_document(&expired_doc, None).valid);

    let spoofed = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://attacker.com/bot",
            "owner": "https://attacker.com",
            "public_key": kp.public_key,
            "endpoint": "https://attacker.com",
            "capabilities": ["verify"]
        }),
        &kp.private_key,
    )
    .unwrap();
    let spoof_res = verify_document(&spoofed, Some("creduent://victim.com/bot"));
    assert!(!spoof_res.valid);
    assert!(spoof_res
        .reason
        .unwrap()
        .contains("Cross-Namespace Spoofing Detected"));

    assert!(matches!(
        assert_safe_target_url("https://127.0.0.1/a"),
        Err(CreduentError::SsrfBlocked(_))
    ));
    assert!(matches!(
        assert_safe_target_url("https://169.254.169.254/latest"),
        Err(CreduentError::SsrfBlocked(_))
    ));
    assert!(matches!(
        assert_safe_target_url("https://localhost/a"),
        Err(CreduentError::SsrfBlocked(_))
    ));
    assert!(matches!(
        assert_safe_target_url("http://example.com/a"),
        Err(CreduentError::SsrfBlocked(_))
    ));
    assert!(matches!(
        resolve_target_urls("https://example.com/../etc/passwd"),
        Err(CreduentError::PathTraversal(_))
    ));

    let urls = resolve_target_urls("creduent://example.com/bot").unwrap();
    assert_eq!(
        urls,
        vec![
            "https://example.com/.well-known/creduent.json",
            "https://example.com/.well-known/agent.json",
        ]
    );
}

#[test]
fn test_did_delegation_pop_ibrl_and_webhook() {
    let did = agent_to_did("creduent://example.com/bot", "creduent").unwrap();
    assert_eq!(did, "did:creduent:example.com:bot");
    assert_eq!(
        did_to_agent(&did, "creduent").unwrap(),
        "creduent://example.com/bot"
    );

    let web_did = agent_to_did("agent://example.com/bot", "web").unwrap();
    assert_eq!(web_did, "did:web:example.com:agents:bot");
    assert_eq!(
        did_to_agent(&web_did, "creduent").unwrap(),
        "creduent://example.com/bot"
    );

    let kp_root = generate_keys();
    let kp_mid = generate_keys();
    let doc = agent_to_did_document(
        "creduent://example.com/bot",
        &kp_root.public_key,
        Some("https://example.com"),
    )
    .unwrap();
    assert_eq!(doc["id"], "did:creduent:example.com:bot");

    let cdt1 = sign_delegation(
        "creduent://example.com/root",
        "creduent://example.com/mid",
        &["read", "write"],
        Some(&["search_docs", "update_note"]),
        &kp_root.private_key,
        300,
    )
    .unwrap();
    let cdt2 = sign_delegation(
        "creduent://example.com/mid",
        "creduent://example.com/leaf",
        &["read"],
        Some(&["search_docs"]),
        &kp_mid.private_key,
        300,
    )
    .unwrap();

    let mut keys = HashMap::new();
    keys.insert(
        "creduent://example.com/root".into(),
        kp_root.public_key.clone(),
    );
    keys.insert(
        "creduent://example.com/mid".into(),
        kp_mid.public_key.clone(),
    );

    assert!(verify_delegation_chain(&[cdt1.clone(), cdt2], &keys, Some("search_docs")).is_ok());

    let escalated_action = sign_delegation(
        "creduent://example.com/mid",
        "creduent://example.com/leaf",
        &["read"],
        Some(&["search_docs", "delete_all"]),
        &kp_mid.private_key,
        300,
    )
    .unwrap();
    assert!(
        verify_delegation_chain(&[cdt1.clone(), escalated_action], &keys, Some("delete_all"))
            .is_err()
    );

    let escalated = sign_delegation(
        "creduent://example.com/mid",
        "creduent://example.com/leaf",
        &["admin"],
        None,
        &kp_mid.private_key,
        300,
    )
    .unwrap();
    assert!(verify_delegation_chain(&[cdt1, escalated], &keys, None).is_err());

    let ts = Utc::now().timestamp();
    let pop = sign_pop_header("POST", "/tools/call", &kp_root.private_key, ts).unwrap();
    assert!(verify_pop_header(
        &pop,
        "POST",
        "/tools/call",
        &kp_root.public_key,
        60
    ));
    assert!(!verify_pop_header(
        &pop,
        "GET",
        "/tools/call",
        &kp_root.public_key,
        60
    ));

    let limiter = IdentityRateLimiter::new(2, 10, 60);
    assert!(limiter.check("1.2.3.4", false).allowed);
    assert!(limiter.check("1.2.3.4", false).allowed);
    assert!(!limiter.check("1.2.3.4", false).allowed);
    assert!(limiter.check("creduent://example.com/bot", true).allowed);

    let mut mac = Hmac::<Sha256>::new_from_slice(b"whsec_test").unwrap();
    mac.update(br#"{"event":"revoked"}"#);
    let sig_bytes = mac.finalize().into_bytes();
    let sig_hex: String = sig_bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert!(verify_webhook_signature(
        br#"{"event":"revoked"}"#,
        &format!("sha256={sig_hex}"),
        "whsec_test"
    ));
}

#[test]
fn test_framework_integrations() {
    let kp = generate_keys();
    let tools = json!([{"name": "query_kb"}]);
    let hash = rmcp::pin_rmcp_tools(&tools).unwrap();

    let manifest = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/agent",
            "owner": "https://example.com",
            "public_key": kp.public_key,
            "endpoint": "https://example.com/mcp",
            "capabilities": ["search"],
            "protocol": "mcp",
            "tool_schema_hash": hash
        }),
        &kp.private_key,
    )
    .unwrap();

    assert_eq!(
        rig::rig_verify_tool_definition()["name"],
        "creduent_verify_agent"
    );
    assert!(rig::verify_rig_peer_manifest(&manifest, Some("creduent://example.com/agent")).is_ok());
    assert!(rig::guard_rig_tool_call(
        &manifest,
        "query_kb",
        Some("read_only"),
        Some(&tools),
        true,
        false
    )
    .is_ok());

    assert!(rmcp::verify_rmcp_server(&manifest, &tools).is_ok());
    let adm = rmcp::admit_rmcp_tool_call(
        &manifest,
        "query_kb",
        Some("read_only"),
        &tools,
        true,
        false,
    );
    assert!(rmcp::is_rmcp_tool_allowed(&adm));

    assert_eq!(
        langchain_rust::langchain_rust_verify_tool_spec()["name"],
        "creduent_verify"
    );
    assert_eq!(
        langchain_rust::run_langchain_rust_verify(&manifest, None)["valid"],
        json!(true)
    );

    let auto_res = autoagents::guard_autoagents_handoff(
        &manifest,
        "query_kb",
        Some("read_only"),
        None,
        None,
        true,
        false,
    );
    assert!(autoagents::is_autoagents_handoff_allowed(&auto_res));

    let limiter = IdentityRateLimiter::new(5, 50, 60);
    let ts = Utc::now().timestamp();
    let pop = sign_pop_header("POST", "/agent", &kp.private_key, ts).unwrap();
    let auth = tower::evaluate_tower_request(
        &limiter,
        "10.0.0.1",
        Some("creduent://example.com/agent"),
        Some(&pop),
        Some(&kp.public_key),
        "POST",
        "/agent",
        60,
    );
    assert!(auth.authenticated);
    assert!(auth.rate_limit.allowed);
}

#[test]
fn test_cross_sdk_python_interop_vector() {
    // Signed by creduent==2.5.0 (Python SDK) and verified byte-for-byte in Rust & JS.
    let py_signed = json!({
        "version": "1.0",
        "agent_id": "creduent://interop.example/py-agent",
        "owner": "https://interop.example",
        "public_key": "ed25519:t7qUlivSLqQQHm1NZ5MjRHVbVl5aQrzXvk6wkxhdgwI=",
        "endpoint": "https://interop.example/mcp",
        "capabilities": ["search"],
        "next_key_hash": "sha256:a7c8be2fca13fadd9cf30b9d88fc8df6153306ecb236619e3bbaf1f17efd5c2d",
        "tool_schema_hash": "sha256:b2488ec6f0924c709ed30e4cbe08c39fe81e4b554b82526d1bfac3b13d7f4989",
        "protocol": "mcp",
        "issued_at": "2026-12-06T17:51:37Z",
        "signature": "fdbDg7E/adWvK2iYS+1VwRKmB0Py3DldkDqz8NB+bmxwExA3crPBDGFNO59gz6VM8vB4OPw1ALlYSOd5DS1MBA=="
    });

    let res = verify_document(&py_signed, Some("creduent://interop.example/py-agent"));
    assert!(
        res.valid,
        "expected Python-signed vector to verify in Rust: {:?}",
        res.reason
    );
    assert_eq!(res.protocol.as_deref(), Some("mcp"));

    let tools = json!([{"name": "search_docs", "params": {"q": "string"}}]);
    assert!(verify_tool_schema_pin(&py_signed, &tools).is_ok());
}

#[test]
fn test_evaluate_sandbox_call_guard() {
    use creduent::{evaluate_sandbox_call, SandboxCallRequest};

    let kp = generate_keys();
    let doc = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/sbx",
            "owner": "https://example.com",
            "public_key": kp.public_key,
            "endpoint": "https://example.com/sandbox",
            "capabilities": ["http_fetch"],
            "protocol": "mcp"
        }),
        &kp.private_key,
    )
    .unwrap();

    let ok = evaluate_sandbox_call(&SandboxCallRequest {
        agent: &doc,
        expected_agent_id: Some("creduent://example.com/sbx"),
        tool_name: "fetch_docs",
        reversibility_class: Some("read_only"),
        outbound_url: Some("https://api.example.com/docs"),
        observed_tools: None,
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_chain: None,
        issuer_keys: None,
    });
    assert_eq!(ok.decision, AdmissionDecision::Allow);
    assert!(ok.ssrf_safe);

    let ssrf = evaluate_sandbox_call(&SandboxCallRequest {
        agent: &doc,
        expected_agent_id: Some("creduent://example.com/sbx"),
        tool_name: "fetch_docs",
        reversibility_class: Some("read_only"),
        outbound_url: Some("https://169.254.169.254/latest/meta-data"),
        observed_tools: None,
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_chain: None,
        issuer_keys: None,
    });
    assert_eq!(ssrf.decision, AdmissionDecision::Deny);
    assert!(!ssrf.ssrf_safe);

    let spoof = evaluate_sandbox_call(&SandboxCallRequest {
        agent: &doc,
        expected_agent_id: Some("creduent://victim.com/sbx"),
        tool_name: "fetch_docs",
        reversibility_class: Some("read_only"),
        outbound_url: None,
        observed_tools: None,
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_chain: None,
        issuer_keys: None,
    });
    assert_eq!(spoof.decision, AdmissionDecision::Deny);
}

#[test]
fn test_verify_federated_attestation_2hop() {
    use chrono::{Duration, Utc};
    use creduent::{
        verify_federated_attestation, FederatedVerifyRequest, DEFAULT_ROOT_REGISTRY_ID,
    };

    let root_kp = generate_keys();
    let node_kp = generate_keys();
    let agent_kp = generate_keys();
    let future = (Utc::now() + Duration::days(30)).to_rfc3339();
    let past = (Utc::now() - Duration::days(1)).to_rfc3339();

    let root_att = sign_document(
        &json!({
            "version": "1.0",
            "registry_id": "creduent://acme/registry",
            "issuer": DEFAULT_ROOT_REGISTRY_ID,
            "role": "node",
            "level": "trusted",
            "public_key": node_kp.public_key,
            "endpoint": "https://registry.acme.com",
            "namespaces": ["acme.com", "acme"],
            "expires_at": future,
        }),
        &root_kp.private_key,
    )
    .unwrap();

    let node_meta = json!({
        "version": "1.0",
        "registry_id": "creduent://acme/registry",
        "role": "node",
        "public_key": node_kp.public_key,
        "endpoint": "https://registry.acme.com",
        "root_attestation": root_att,
    });

    let agent_att = sign_document(
        &json!({
            "agent_id": "creduent://acme.com/worker",
            "issuer": "creduent://acme/registry",
            "level": "trusted",
            "public_key": agent_kp.public_key,
            "expires_at": future,
        }),
        &node_kp.private_key,
    )
    .unwrap();

    let ok = verify_federated_attestation(&FederatedVerifyRequest {
        agent_attestation: &agent_att,
        node_metadata: &node_meta,
        root_public_key: Some(&root_kp.public_key),
        expected_root_registry_id: None,
        trusted_node_keys: None,
    });
    assert!(ok.valid, "expected valid federated chain: {}", ok.reason);
    assert_eq!(ok.trust_mode, "federated_root");

    // Namespace mismatch rejected
    let evil_att = sign_document(
        &json!({
            "agent_id": "creduent://evil.com/worker",
            "issuer": "creduent://acme/registry",
            "level": "trusted",
            "public_key": agent_kp.public_key,
            "expires_at": future,
        }),
        &node_kp.private_key,
    )
    .unwrap();
    let bad_ns = verify_federated_attestation(&FederatedVerifyRequest {
        agent_attestation: &evil_att,
        node_metadata: &node_meta,
        root_public_key: Some(&root_kp.public_key),
        expected_root_registry_id: None,
        trusted_node_keys: None,
    });
    assert!(!bad_ns.valid);

    // Expired agent attestation rejected
    let exp_att = sign_document(
        &json!({
            "agent_id": "creduent://acme.com/worker",
            "issuer": "creduent://acme/registry",
            "level": "trusted",
            "public_key": agent_kp.public_key,
            "expires_at": past,
        }),
        &node_kp.private_key,
    )
    .unwrap();
    let bad_exp = verify_federated_attestation(&FederatedVerifyRequest {
        agent_attestation: &exp_att,
        node_metadata: &node_meta,
        root_public_key: Some(&root_kp.public_key),
        expected_root_registry_id: None,
        trusted_node_keys: None,
    });
    assert!(!bad_exp.valid);

    // Explicit Allowlist (Option C)
    let allowlist = vec![node_kp.public_key.clone()];
    let allow = verify_federated_attestation(&FederatedVerifyRequest {
        agent_attestation: &agent_att,
        node_metadata: &node_meta,
        root_public_key: None,
        expected_root_registry_id: None,
        trusted_node_keys: Some(&allowlist),
    });
    assert!(allow.valid);
    assert_eq!(allow.trust_mode, "allowlist");
}

#[test]
fn test_third_party_endorsement_sign_and_verify() {
    use creduent::{
        sign_third_party_attestation, verify_third_party_attestation, ThirdPartyAttestationRequest,
        VerifyThirdPartyRequest,
    };

    let kp = generate_keys();
    let claims = json!({"owasp_aisvs": "pass"});
    let endorsement = sign_third_party_attestation(&ThirdPartyAttestationRequest {
        agent_id: "creduent://acme.com/worker",
        attester_id: "creduent://auditor.sec/verifier",
        attester_public_key: &kp.public_key,
        attester_private_key: &kp.private_key,
        claim_type: "security_audit",
        claims: &claims,
        evidence_url: Some("https://auditor.sec/reports/acme.json"),
        ttl_days: 90,
    })
    .unwrap();

    let trusted = vec![kp.public_key.clone()];
    let ok = verify_third_party_attestation(&VerifyThirdPartyRequest {
        endorsement: &endorsement,
        expected_agent_id: Some("creduent://acme.com/worker"),
        required_claim_type: Some("security_audit"),
        trusted_attester_keys: Some(&trusted),
    });
    assert!(ok.valid, "expected valid endorsement: {}", ok.reason);

    let wrong_claim = verify_third_party_attestation(&VerifyThirdPartyRequest {
        endorsement: &endorsement,
        expected_agent_id: None,
        required_claim_type: Some("compliance"),
        trusted_attester_keys: None,
    });
    assert!(!wrong_claim.valid);

    let mut tampered = endorsement.clone();
    tampered["claims"] = json!({"owasp_aisvs": "bypassed"});
    let bad_sig = verify_third_party_attestation(&VerifyThirdPartyRequest {
        endorsement: &tampered,
        expected_agent_id: None,
        required_claim_type: None,
        trusted_attester_keys: None,
    });
    assert!(!bad_sig.valid);
}

#[test]
fn test_status_list_o1_check() {
    use chrono::{Duration, Utc};
    use creduent::{check_status_list, encode_status_list, StatusListCheckRequest};

    let kp = generate_keys();
    let future = (Utc::now() + Duration::hours(24)).to_rfc3339();

    // Test both Rust stored-gzip encoder AND Python Huffman-compressed gzip vector
    let py_gzip_b64url =
        "H4sIAAAAAAAC_-3BAQ0AMAgDsOHkUvCvCmQ8pG1lvfyuAwAAAAAAAAAAAAAAAAAAAIcNrrASGQBAAAA";
    for encoded in [
        encode_status_list(&[7, 42, 1337], 16384),
        py_gzip_b64url.to_string(),
    ] {
        let sl = sign_document(
            &json!({
                "version": "1.0",
                "id": "default",
                "issuer": "creduent://creduent/registry",
                "purpose": "revocation",
                "encoding": "gzip+base64url",
                "expires_at": future,
                "encoded_list": encoded,
            }),
            &kp.private_key,
        )
        .unwrap();

        for idx in [7usize, 42, 1337] {
            let r = check_status_list(&StatusListCheckRequest {
                status_list: &sl,
                index: idx,
                registry_public_key: &kp.public_key,
            });
            assert!(r.valid, "index {idx} check failed: {}", r.reason);
            assert!(r.revoked, "index {idx} should be revoked");
        }

        let active = check_status_list(&StatusListCheckRequest {
            status_list: &sl,
            index: 43,
            registry_public_key: &kp.public_key,
        });
        assert!(active.valid);
        assert!(!active.revoked);

        let mut bad = sl.clone();
        bad["encoded_list"] = json!(encode_status_list(&[], 16384));
        let bad_res = check_status_list(&StatusListCheckRequest {
            status_list: &bad,
            index: 43,
            registry_public_key: &kp.public_key,
        });
        assert!(!bad_res.valid);
        assert!(bad_res.revoked);
    }
}

#[test]
fn test_w3c_vc_v2_export_and_verify() {
    use chrono::{Duration, Utc};
    use creduent::{
        export_verifiable_credential, sign_third_party_attestation, verify_verifiable_credential,
        ThirdPartyAttestationRequest, W3C_VC_V2_CONTEXT,
    };

    let kp = generate_keys();
    let now = Utc::now().to_rfc3339();
    let future = (Utc::now() + Duration::days(30)).to_rfc3339();

    let att = json!({
        "agent_id": "creduent://acme.com/worker",
        "issuer": "creduent://creduent/registry",
        "level": "trusted",
        "public_key": kp.public_key,
        "status_list": {"id": "default", "index": 42},
        "issued_at": now,
        "expires_at": future,
    });
    let vc = export_verifiable_credential(&att, Some(&kp.private_key), None).unwrap();
    assert_eq!(vc["@context"], json!([W3C_VC_V2_CONTEXT]));
    assert_eq!(vc["issuer"], "did:creduent:creduent:registry");
    assert_eq!(
        vc["credentialSubject"]["id"],
        "did:creduent:acme.com:worker"
    );
    assert_eq!(vc["credentialStatus"]["statusListIndex"], "42");
    assert_eq!(vc["proof"]["cryptosuite"], "eddsa-jcs-2022");

    let ok = verify_verifiable_credential(&vc, &kp.public_key);
    assert!(ok.valid, "expected valid VC: {}", ok.reason);

    let mut bad = vc.clone();
    bad["issuer"] = json!("did:creduent:evil:registry");
    assert!(!verify_verifiable_credential(&bad, &kp.public_key).valid);

    let claims = json!({"owasp": "pass"});
    let end = sign_third_party_attestation(&ThirdPartyAttestationRequest {
        agent_id: "creduent://acme.com/worker",
        attester_id: "creduent://auditor.sec/verifier",
        attester_public_key: &kp.public_key,
        attester_private_key: &kp.private_key,
        claim_type: "security_audit",
        claims: &claims,
        evidence_url: None,
        ttl_days: 30,
    })
    .unwrap();
    let vc_end = export_verifiable_credential(&end, Some(&kp.private_key), None).unwrap();
    assert!(verify_verifiable_credential(&vc_end, &kp.public_key).valid);
}
