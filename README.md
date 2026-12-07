# Creduent Rust SDK

[![Crates.io](https://img.shields.io/crates/v/creduent.svg?color=blue)](https://crates.io/crates/creduent)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](https://github.com/idevsec/creduent-rs/blob/main/LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.75%2B-orange)](https://www.rust-lang.org/)

The official Rust SDK for the **[Creduent Protocol](https://idevsec.com/creduent)**, the open standard for cryptographic AI agent identity, Ed25519 signing, capability delegation, and attestation.

### What is Creduent?

**Creduent** is an open application-layer protocol for cryptographic identity and trust verification of autonomous AI agents, created by Kashish Kanojia and stewarded by IDevSec. The official Rust SDK is developed and maintained by IDevSec.

Performs fully **decentralized, local Ed25519 signature verification** using `ed25519-dalek` and RFC 8785 JSON Canonicalization Scheme (JCS), with optional async HTTP resolution (`reqwest` + `tokio`) behind the `http` feature flag.

> **Protocol**: [idevsec.com/creduent](https://idevsec.com/creduent) | **Docs**: [idevsec.com/creduent/docs](https://idevsec.com/creduent/docs) | **Registry**: [creduent.idevsec.com](https://creduent.idevsec.com)

---

## Key Features

- **Decentralized Verification**: Validates Ed25519 signatures locally over RFC 8785 JCS canonicalized `creduent.json` (and legacy `agent.json`) manifests (`verify_document`).
- **Pre-Rotation Key Commitment (`next_key_hash`)**: Computes `sha256:<64-hex>` commitments (`compute_next_key_hash`) and verifies rotation continuity (`verify_key_rotation`) even under key compromise.
- **Tool-Schema Hash Pinning (`tool_schema_hash`)**: Pins JCS-canonicalized MCP tool definitions (`compute_tool_schema_hash`, `verify_tool_schema_pin`) for `MCP03` rug-pull protection.
- **Deterministic Admission Gate (`evaluate_admission`)**: Evaluates identity, registry binding, DNSSEC, tool-schema pin, CDT delegation, and `ProvenanceGuard` reversibility (`Allow`, `RequireApproval`, `Deny`).
- **Code-Execution Sandbox Guard (`evaluate_sandbox_call`)**: Host-side enforcement for sandboxed code execution (V8 isolates, containers, WASM) combining `verify_document`, optional `verify_delegation_chain`, `assert_safe_target_url` SSRF IP-pinning, `evaluate_admission`, and host-signed `PoP` headers.
- **Cross-Registry Root-and-Node Trust & Federated Attestation (`CREDUENT-005`)**: Verify 2-hop `Root -> Node -> Agent` attestation chains (`verify_federated_attestation`), fetch `/.well-known/creduent-registry.json` metadata (`fetch_registry_metadata` under `http`), and sign/verify third-party endorsements (`sign_third_party_attestation`, `verify_third_party_attestation`).
- **StatusList Bitstring Revocation (`CREDUENT-010`)**: Zero-dependency `encode_status_list` and `check_status_list` with pure-Rust RFC 1952/1951 gzip decompression for $O(1)$ offline/WASM revocation checks.
- **W3C VC v2.0 Export & Verification (`CREDUENT-011`)**: Export attestations and endorsements as W3C Verifiable Credentials v2.0 (`export_verifiable_credential`) and verify `eddsa-jcs-2022` proofs (`verify_verifiable_credential`).
- **SSRF, Redirect, Expiry & Spoofing Hardening**: Blocks localhost, private/link-local/metadata IPs (`assert_safe_target_url`), enforces fail-closed `keys[].expires_at` checks, rejects `..` path traversal, and detects cross-namespace spoofing.
- **Transport Protocol Hints (`protocol`)**: Validates optional `mcp`, `a2a`, `openapi`, `grpc`, and `ws` transport hints.
- **W3C DID Interoperability**: Bidirectional `did:creduent` and `did:web` mapping (`agent_to_did`, `did_to_agent`, `agent_to_did_document`).
- **Cryptographic Delegation & PoP (CREDUENT-007)**: Signs attenuated Capability Delegation Tokens (`sign_delegation`), verifies multi-hop chains up to depth 8 (`verify_delegation_chain`), and signs/verifies HTTP Proof-of-Possession headers (`sign_pop_header`, `verify_pop_header`).
- **Identity-Based Rate Limiting (IBRL, CREDUENT-008)**: Thread-safe `IdentityRateLimiter` separating anonymous IP quotas from verified agent tiers.
- **Rust AI-Agent & MCP Integrations**: Lightweight adapters in `creduent::integrations` for `rig`, `rmcp`, `langchain_rust`, `autoagents`, and `tower` / `axum`.

---

## Installation

Add `creduent` to your `Cargo.toml`:

```toml
[dependencies]
creduent = "2.7.0"

# Enable async HTTP discovery and registry client:
# creduent = { version = "2.7.0", features = ["http"] }
```

---

## Quickstart

### 1. Generate Keys, Sign, and Verify Locally

```rust
use creduent::{generate_keys, sign_document, verify_document};
use serde_json::json;

let kp = generate_keys();

let doc = sign_document(
    &json!({
        "version": "2.0",
        "identity": {
            "agent_id": "creduent://example.com/bot",
            "owner": "https://example.com",
            "endpoint": "https://example.com/mcp",
            "keys": [{
                "id": "key-1",
                "type": "ed25519",
                "public_key": kp.public_key,
                "status": "active"
            }]
        },
        "policy": {
            "capabilities": ["search"]
        },
        "protocol": "mcp"
    }),
    &kp.private_key,
)?;

let res = verify_document(&doc, Some("creduent://example.com/bot"));
assert!(res.valid);
```

### 2. Pre-Rotation (`next_key_hash`), Tool Pinning (`tool_schema_hash`), and `evaluate_admission`

```rust
use creduent::{
    compute_next_key_hash, compute_tool_schema_hash, evaluate_admission,
    generate_keys, sign_document, verify_key_rotation, AdmissionDecision, AdmissionRequest,
};
use serde_json::json;

let k1 = generate_keys();
let k2 = generate_keys();
let tools = json!([{"name": "search_docs", "params": {"query": "string"}}]);

let nkh = compute_next_key_hash(&k2.public_key)?;
let tsh = compute_tool_schema_hash(&tools)?;

let doc1 = sign_document(
    &json!({
        "version": "1.0",
        "agent_id": "creduent://example.com/bot",
        "owner": "https://example.com",
        "public_key": k1.public_key,
        "endpoint": "https://example.com/mcp",
        "capabilities": ["search"],
        "next_key_hash": nkh,
        "tool_schema_hash": tsh
    }),
    &k1.private_key,
)?;

let admission = evaluate_admission(&AdmissionRequest {
    agent: &doc1,
    tool_name: "search_docs",
    reversibility_class: Some("read_only"),
    observed_tools: Some(&tools),
    is_registry_bound: true,
    require_dnssec: false,
    has_steward_approval: false,
    delegation_valid: None,
});
assert_eq!(admission.decision, AdmissionDecision::Allow);
```

### 3. Async Resolution & Registry Attestation (`features = ["http"]`)

```rust
use creduent::{resolve_and_verify, verify_agent};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let res = resolve_and_verify("creduent://idevsec/steward").await?;
    println!("Valid: {}, Agent: {}", res.valid, res.agent_id);

    let trusted = verify_agent("creduent://idevsec/steward", None).await;
    println!("Registry verified: {trusted}");
    Ok(())
}
```

### 4. Code-Execution Sandbox Guard (`evaluate_sandbox_call`)

Enforce host-side Creduent verification, SSRF target pinning, admission gating, and Proof-of-Possession (`PoP`) header minting around sandboxed code execution:

```rust
use creduent::{evaluate_sandbox_call, SandboxCallRequest};

let guard = evaluate_sandbox_call(&SandboxCallRequest {
    agent_doc: &agent_doc,
    expected_agent_id: Some("creduent://example.com/bot"),
    target_url: "https://api.example.com/v1/search",
    tool_name: "search_docs",
    reversibility_class: Some("read_only"),
    observed_tools: Some(&tools),
    is_registry_bound: true,
    require_dnssec: false,
    has_steward_approval: false,
    cdt_chain: None,
    required_capability: Some("search"),
    trusted_delegator_keys: None,
    host_private_key: Some(&kp.private_key),
    http_method: Some("POST"),
    token_id: Some("sandbox-call-1"),
});
```

Run the full runnable example:

```bash
cargo run --example sandbox_guard
```

### 5. Framework Integrations (`creduent::integrations`)

- `creduent::integrations::rig`: `rig_verify_tool_definition()`, `guard_rig_tool_call()`, `verify_rig_peer_manifest()`
- `creduent::integrations::rmcp`: `pin_rmcp_tools()`, `verify_rmcp_server()`, `admit_rmcp_tool_call()`
- `creduent::integrations::langchain_rust`: `langchain_rust_verify_tool_spec()`, `run_langchain_rust_verify()`
- `creduent::integrations::autoagents`: `guard_autoagents_handoff()`, `is_autoagents_handoff_allowed()`
- `creduent::integrations::tower`: `evaluate_tower_request()` (PoP header verification + `IdentityRateLimiter` IBRL)

---

## Testing & Verification

```bash
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
cargo doc --no-deps --all-features
```

## License

Apache-2.0. See [LICENSE](LICENSE).

