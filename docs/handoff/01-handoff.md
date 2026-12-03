# Handoff 01: Axiom Thin Guard & MCP Connector (Fastest Path, Ecosystem-Friendly)

**Scenario:** You want desktop apps like **Axiom** (and AI coding hosts like Claude Code, Cursor, Codex, Hermes) to get instant `<10s` agent protection **without** forcing end users through a 20-minute Node/DKG/Blazegraph install — while remaining 100% compatible with [umanitek/agent-blackbox](https://github.com/umanitek/agent-blackbox) so it complements rather than competes with Umanitek.  
**Estimated Effort:** 2–4 weeks for a clean MVP (1 developer + AI coding agent).  
**Recommended Stack:** Single static Rust binary (`axiom-guard` / neutral connector name) with optional bridge mode to a full local Umanitek Blackbox installation.

## 1. Core Positioning & Non-Goals (Strict Scope Boundaries)

* **Positioning:** A lightweight **thin-client runtime guard & MCP connector** for desktop apps — NOT a competitor or full rewrite of Agent Blackbox.
* **Out of Scope (MVP):**
  * Do NOT build a P2P DKG node, Blazegraph/Oxigraph server, or community reputation engine.
  * Do NOT build a web dashboard server on localhost (avoid localhost CORS/DNS-rebinding surfaces).
  * Do NOT build OS-level kernel sandboxes (Landlock/Seatbelt/AppContainer) or Enterprise SIEM/MDM in MVP.
  * Do NOT copy proprietary code or branding from `umanitek/agent-blackbox` (clean-room implementation; if reusing MIT-licensed schemas/constants, preserve MIT notices).

## 2. Architecture Overview

```text
Desktop App (Axiom) / AI Host (Claude Code, Cursor, Hermes)
        |
        +---> [Thin Guard Binary: single <15MB executable]
                  |-- 1. Offline Policy Engine (<5ms p99, embedded/signed ruleset)
                  |-- 2. MCP stdio Wrapper (`guard mcp-wrap -- <server>`)
                  |-- 3. Local Redacted JSONL Audit Log (salted hash chain)
                  |
                  +--- (Optional "Full Protection" Toggle) ---> Full Umanitek Agent Blackbox / DKG Node
```

### Two Operating Modes
1. **Instant Lite Mode (Default — 0 setup, works offline in <5s):**
   * Loads a compact, Ed25519-signed ruleset bundle shipped with the binary (updated asynchronously over HTTPS with rollback protection).
   * Runs fast deterministic checks: shell AST parsing (`tree-sitter-bash`), canonical path protection (Windows/macOS/Linux, handling `\` vs `/`, `~`, `..`, symlinks), secret redaction (Bearer, Basic, provider keys, BIP-39 CRLF-safe seed detection), and network egress checks (blocking `169.254.169.254` / link-local by default).
   * Wraps MCP servers via stdio (`guard mcp-wrap`) to pin `tools/list` schemas and inspect `tools/call` arguments before execution.
2. **Connected Full Mode (Opt-In Upgrade):**
   * Detects if full Umanitek Agent Blackbox (`1.7.2+`) is installed locally and optionally forwards telemetry/sync or defers policy updates to the user's verified DKG ruleset without breaking Axiom's startup speed.

## 3. Hard Security Invariants (Lessons Learned from Blackbox 1.7.1 Audit)

Every one of these must be enforced by construction and covered by automated tests:
* **Cross-Platform Path Canonicalization:** Normalize Windows `\` and POSIX `/` separators, resolve symlinks/realpaths, and inspect both single string paths and list arguments (`{"paths": [...]}`).
* **CRLF-Safe Integrity Checks:** Normalize line endings before hashing embedded wordlists (e.g., BIP-39) so Windows checkouts never silently disable detectors.
* **Redaction at the Sink Boundary:** Redact all `Authorization` schemes (including `Basic`), short/quoted passwords, `curl -u`, URL `user:password@`, and metadata fields before any log line touches disk.
* **Cache Binding:** Never cache an `allow` verdict solely by `tool_call_id` — always bind cached decisions to `(tool_call_id, canonical_args_hash)`.
* **Body Size & Type Strictness:** Enforce strict request size limits (fail-closed above cap) and strict boolean type validation (no `bool()` vs `is False` type confusion).

## 4. Phased Implementation Plan

| Phase | Deliverable | Acceptance Criteria |
| :--- | :--- | :--- |
| **Phase 1 (Week 1)** | Core Rust CLI + `scan --stdin --offline` + path/secret/shell checks | Single binary `<15MB`, zero external runtime deps, `<5ms` p99 check latency, passes Windows + Linux path & CRLF tests |
| **Phase 2 (Week 2)** | Signed Ruleset Loader (Ed25519 + monotonic version + expiry) | Rejects unsigned, expired, or rolled-back bundles; works 100% offline with bundled defaults |
| **Phase 3 (Week 3)** | MCP stdio Wrapper (`mcp-wrap`) + Local Hash-Chained JSONL Log | Pins `tools/list` schema hashes (flags rug-pull changes); redacts all dummy secrets before writing logs |
| **Phase 4 (Week 4)** | Axiom Integration + Optional Full-Blackbox Connector Toggle | Axiom installs and runs protected in `<10s` on clean Windows 11 & Linux machines; optional toggle connects to full Blackbox when present |

## 5. Verification & Deliverable Checklist
* Automated `cargo test` suite covering Windows path separators, CRLF wordlists, list-typed path arguments, Basic Auth redaction, link-local blocking, and MCP schema mutation detection.
* Zero hardcoded secrets, zero unauthenticated localhost HTTP listeners, and a clear UI badge distinguishing **Lite (Advisory / Hook + MCP)** vs **Full (OS Sandbox / Verified DKG)** coverage.
