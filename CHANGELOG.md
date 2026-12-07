# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.6.0] - 2026-12-07

### Added
- **Code-Execution Sandbox Guard (`src/sandbox.rs`)**: Added `evaluate_sandbox_call`, `SandboxCallRequest`, and `SandboxCallResult` to unify host-side `verify_document`, optional `verify_delegation_chain`, `assert_safe_target_url` SSRF IP-pinning, `evaluate_admission` gating, and host-signed `PoP` header minting for sandboxed code execution (V8 isolates, containers, WASM).
- **Runnable Sandbox Example (`examples/sandbox_guard.rs`)**: Demonstrates host-side enforcement allowing `read_only` search calls with PoP headers and requiring steward approval for `irreversible` calls.
- **WASM Target Support (`wasm32-unknown-unknown`)**: Added `getrandom` `js` feature configuration for `wasm32` targets in `Cargo.toml`.

## [2.5.0] - 2026-12-06

### Added
- **Initial `creduent` Rust SDK (`v2.5.0`)**: Full parity with `@idevsec/creduent@2.5.0` and `creduent==2.5.0`.
- **Core Cryptography & RFC 8785 JCS (`src/crypto.rs`)**: `generate_keys`, `sign_document`, `verify_signature`, `canonicalize_jcs`, `compute_next_key_hash`, `compute_tool_schema_hash`, and `verify_webhook_signature`.
- **Verification & Hardening (`src/verify.rs`)**: `verify_document` (v1.0/v1.1 and v2.0), `verify_key_rotation`, `verify_tool_schema_pin`, `protocol` hints (`mcp`, `a2a`, `openapi`, `grpc`, `ws`), fail-closed `keys[].expires_at`, `assert_safe_target_url` SSRF guard, and cross-namespace spoofing detection.
- **Deterministic Admission Gate (`src/admission.rs`)**: `evaluate_admission` and `ProvenanceGuard` (`ReversibilityClass`) returning `Allow`, `RequireApproval`, or `Deny`.
- **DID, Delegation & IBRL (`src/did.rs`, `src/delegation.rs`, `src/ibrl.rs`)**: `agent_to_did`, `did_to_agent`, `agent_to_did_document`, `sign_delegation`, `verify_delegation_chain`, `sign_pop_header`, `verify_pop_header`, and `IdentityRateLimiter`.
- **Optional Async HTTP Client (`src/client.rs`, `http` feature)**: `resolve_and_verify`, `resolve_agent`, and `verify_agent` with redirect blocking.
- **Rust AI-Agent & MCP Integrations (`src/integrations/`)**: Adapters for `rig`, `rmcp`, `langchain_rust`, `autoagents`, and `tower`.
- **CI & Supply-Chain Workflows**: Added `.github/workflows/ci.yml`, `.github/workflows/dco.yml`, and `.github/workflows/release.yml`.

