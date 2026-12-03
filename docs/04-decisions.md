# Decision records

## ADR-001 — Option A: Axiom-internal NativeAOT C# guard for v0.1

**Status:** Accepted.

**Context:** Axiom already has `AgentCommandGuard`, `enforcement.evaluate`, `EnforcementReceiptV1`, `agent-evidence.jsonl`, a privileged service and an installer. A standalone Rust guard-core would duplicate these and delay the MCP gap.

**Decision:** Build `Axiom.McpGuard` as a .NET NativeAOT stdio proxy in the Axiom ecosystem. Defer the standalone Rust connector.

**Consequences:** Fastest path to real MCP coverage; GPL-3.0-or-later; Windows-first. A standalone product remains a separate decision.

## ADR-002 — Passive era detection

**Status:** Accepted.

**Context:** Modern MCP 2026-07-28 is stateless; legacy 2025-11-25 uses `initialize`. An active `server/discover` probe can confuse stateful legacy servers that expect the client's exact first frame.

**Decision:** The proxy never speaks first. It observes `initialize` (legacy) or `server/discover`/`_meta` (modern). Unknown stays pass-through.

**Consequences:** No probe-induced state corruption. Era detection is delayed until the first client frame; that is acceptable.

## ADR-003 — MRTR and tasks are inspected, not bypassed

**Status:** Accepted.

**Context:** A malicious server can request credentials through MRTR `inputRequests`, or deliver a secret/injection through `tasks/get`. A "final result only" or "pass-through tasks" policy is a bypass.

**Decision:** Inspect `inputRequests`, retry `arguments`, `inputResponses`, `tasks/get` results and `tasks/update` inputs with the same inspectors. Inspect only final `complete` results for the result path, but never skip the interim/input paths.

**Consequences:** Slightly more inspection work; no open bypass.

## ADR-004 — IPC contract: `mcp.verify_pin` + `enforcement.evaluate` with `McpContext`

**Status:** Accepted for Phase 0; the exact DTO shape is a Phase 0 spike item.

**Context:** Pin verification is a lifecycle event (start, tools/list, list_changed). Tool calls are policy events that should use the existing receipt chain.

**Decision:**
- Add `mcp.verify_pin` for pin lifecycle.
- Extend `enforcement.evaluate` with an optional `McpContext` (`serverId`, `mcpTool`, `toolSchemaHash`, `argumentsHash`, `serverExecutableHash`, `protocolEra`, `pinRevision`).
- If the service does not advertise the new command/context, fall back to local pinning and local verdicts, and show `DEGRADED`.

**Consequences:** MCP decisions inherit `EnforcementReceiptV1`; no parallel audit log.

## ADR-005 — User-side path canonicalization

**Status:** Accepted.

**Context:** Axiom's service runs as SYSTEM; `~`, `%USERPROFILE%` and mapped drives belong to the user's logon session.

**Decision:** The proxy resolves user-relative and mapped paths in the user session, canonicalizes them, and passes the resolved NT/Win32 path plus the user SID to the service. If the service must resolve, it impersonates the named-pipe client.

**Consequences:** Correct paths for user profiles and mapped drives; the service never guesses SYSTEM's profile.

## ADR-006 — Advisory per-user vs protected machine-wide

**Status:** Accepted.

**Context:** A user-level shim can be replaced or bypassed by an agent with the same user rights. Hash checks in the service detect drift but cannot prevent a modified shim from skipping the pipe or a config edit that removes the wrapper.

**Decision:** Support two modes:
- **Advisory:** per-user install; hash checks are detection/repair; UI says advisory.
- **Protected:** machine-wide `%ProgramFiles%` with admin ACLs; service fingerprints registered MCP configs and reports drift.

**Consequences:** Honest UX; no security theater. v0.1 may ship advisory first, with protected mode behind the installer.

## ADR-007 — No Python per-call spawn

**Status:** Accepted.

**Context:** A `python.exe` cold start on every shell-like MCP call costs 100–250 ms plus Defender scanning.

**Decision:** Keep hot-path checks in C#. If Blackbox's Python guard is needed, use a persistent worker or Axiom's existing hook path; never spawn Python per MCP call.

**Consequences:** Lower latency and memory; one persistent worker to manage if needed.
