# Handoff 04 — Axiom MCP Guard (accepted plan)

**Status:** Accepted for Phase 0. Supersedes Handoff 03.
**Date:** 2026-12-03.
**Product decision:** Option A — an Axiom-internal, NativeAOT .NET MCP guard (`Axiom.McpGuard`) for v0.1. The standalone Rust connector is deferred.

---

## 1. Why Option A

Axiom already has the pieces an MCP guard needs:

- an authenticated local named pipe (`\\.\pipe\Axiom.Service.v1`);
- `enforcement.evaluate` with `EnforcementVerdictDto` and `EnforcementReceiptV1`;
- a local evidence feed (`agent-evidence.jsonl`);
- the Agents / Guard Health UI;
- an installer and update path;
- an existing local guard (`AgentCommandGuard`) and optional Blackbox integration.

Building a parallel Rust guard-core would duplicate the guard, lose per-agent context, add a second installer/signing pipeline, and turn a 4–6 week MCP gap into an 8–12+ week platform project. The standalone Rust connector remains a separate product only if a concrete non-Axiom use case appears.

## 2. The five accepted corrections

### Correction 1 — NativeAOT and no Python spawn per call

- `Axiom.McpGuard` is published with **NativeAOT** for Windows x64.
- No `python.exe` is spawned per MCP call.
- Hot-path checks (paths, secrets, destructive shell, pin) are C# in the proxy or in a persistent service-side guard.
- Blackbox, if needed, is reached through one of:
  - Axiom's existing Python hook path / a persistent Python worker owned by the service;
  - the loopback HTTP verdict route (standalone fallback only);
  - a future stable Axiom IPC bridge.
- A per-call Python cold start (100–250 ms + Defender) is not acceptable.

### Correction 2 — Self-protection is honest

- A per-user shim under `%LOCALAPPDATA%` cannot be made tamper-proof against an agent running as the same user.
- Three bypasses must be acknowledged:
  1. a modified shim can skip the named pipe and forward directly to the server;
  2. the agent can edit the host's MCP configuration and remove the wrapper;
  3. a normal .NET process in a user-writable folder is exposed to startup hooks / DLL planting (NativeAOT removes the managed startup-hook and DLL vectors, not the config bypass).
- v0.1 supports two install modes:
  - **Advisory (per-user):** clearly labelled; service hash checks are detection/repair, not a guarantee.
  - **Protected (machine-wide):** shim under `%ProgramFiles%` with admin ACLs; the service periodically fingerprints registered MCP configuration files and reports drift.
- The UI must never say "protected" for the advisory mode.

### Correction 3 — MCP 2026-07-28 bypasses closed

- **MRTR:** inspect `inputRequests` for credential phishing / prompt injection; inspect `arguments` and `inputResponses` on every retry; inspect only the final `complete` result, but never trust the retry blindly.
- **Tasks:** inspect `tasks/get` results with the same `InspectResult()` path; do not leave task results as an uninspected bypass. `tasks/update` inputs are inspected like MRTR inputs.
- **No active `server/discover` probe:** the proxy **never speaks first**. It observes the first client frame:
  - `initialize` → legacy;
  - `server/discover` or `_meta` → modern;
  - otherwise unknown → pass through and keep observing.
  This avoids confusing stateful legacy servers that expect the client's exact first capabilities.

### Correction 4 — User-context paths vs SYSTEM service

- The proxy runs in the user's session. It resolves `~`, `%USERPROFILE%`, relative paths and mapped drives in that session, then canonicalizes with `GetFinalPathNameByHandle` where possible.
- The service receives the **resolved canonical path** plus the user SID/profile identifier. It does not try to expand `~` or `%USERPROFILE%` in SYSTEM context.
- If the service must resolve a path itself, it impersonates the named-pipe client (`ImpersonateNamedPipeClient`) for the duration of the resolution.
- Matching rules store the canonical NT/Win32 path and the SID; `~` rules are expanded per user before matching, never against SYSTEM's profile.

### Correction 5 — Clean IPC contract

- **New command: `mcp.verify_pin`**
  - Called at proxy start, after `tools/list`, and on `tools/list_changed` / `toolsListChanged`.
  - Payload: server ID, executable hash, args hash, cwd, env keys, protocol era, full tool definitions.
  - Response: approved/blocked tools, pin revision, reason.
- **Existing command: `enforcement.evaluate`**
  - Called for every `tools/call` with an optional `McpContext` object:
    - `serverId`, `mcpTool`, `toolSchemaHash`, `argumentsHash`, `serverExecutableHash`, `protocolEra`, `pinRevision`.
  - Every MCP decision therefore gets the existing `EnforcementReceiptV1` chain and the same policy engine.
- Additive fields are backward-compatible; the service advertises `mcp.verify_pin` and `McpContext` through capabilities. If the service is older, the proxy falls back to local pinning/verdicts and reports `DEGRADED`.

**Implementation status (2026-12-03):** the guard-side `mcp.verify_pin` client and `McpContext` are implemented; `AxiomServiceE2ETests` proves both commands against a contract-faithful named-pipe stub. The production `Axiom.Service` still needs the `mcp.verify_pin` command.

## 3. Product shape

- Axiom-internal v0.1: `Axiom.McpGuard.exe` (NativeAOT), integration in the Axiom repo or this component repo first.
- Standalone Rust connector: deferred to a separate product decision. Not in this milestone.
- Axiom's own `Axiom.McpServer` must be modernized in the same MCP milestone: `server/discover`, `_meta`, `resultType`, `ttlMs`/`cacheScope`, and no legacy-only assumption.

## 4. Phase 0 — 3 days

### Day 1 — NativeAOT + IPC + paths

- Build a minimal NativeAOT `Axiom.McpGuard` that calls `\\.\pipe\Axiom.Service.v1`.
- Measure: binary size, RSS per instance, cold start.
- Verify path resolution in the user session vs the SYSTEM service; implement user-side canonicalization.
- Decide `ImpersonateNamedPipeClient` vs user-side canonicalization (default: user-side).

### Day 2 — Passive dual-era pump + bypass tests

- Build a passive stdio pump (no active probe).
- Mock servers:
  - legacy 2025-11-25;
  - modern 2026-07-28;
  - `subscriptions/listen`;
  - MRTR with `inputRequests`/`inputResponses`;
  - `tasks/get` result with a secret/injection.
- Verify: no injected `initialize`, no server-first speech, MRTR and task results inspected, schema change invalidates the pin.

### Day 3 — Blackbox signal + install mode

- Decide how the service gets the Blackbox signal without per-call Python:
  - persistent Python worker;
  - loopback HTTP `/api/guard/verdict`;
  - existing Axiom Python hook bridge.
- Measure latency for each.
- Decide `%ProgramFiles%` protected mode vs advisory per-user mode for v0.1.
- Write a 2-page decision note.

## 5. Exit criteria for Phase 0

1. NativeAOT binary builds and runs on Windows 11 x64.
2. Measured cold start, RSS, and 1 KiB/512 KiB p99.
3. Legacy and modern mock servers both pass through correctly.
4. MRTR `inputRequests` and retry `inputResponses` are inspected.
5. `tasks/get` result is inspected.
6. Schema change blocks `tools/call` until approved.
7. Path resolution works for `~`, `%USERPROFILE%`, relative paths and a mapped drive from the user session.
8. The Axiom IPC contract is proven with a fake pipe server or a real Axiom service.
9. A clear go/no-go and a revised estimate.

## 6. Non-goals for v0.1

- Remote HTTP MCP.
- External ruleset updater.
- New agent-hook adapters.
- Rust guard-core rewrite.
- OS sandbox.
- Localhost dashboard.
- Claiming per-user mode is tamper-proof.
