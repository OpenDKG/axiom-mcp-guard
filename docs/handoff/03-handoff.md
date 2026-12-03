# Handoff 03: Axiom Thin Guard & MCP Connector — Revision 2

**Status:** Corrected for **OpenDKG/Axiom** and **MCP 2026-07-28**. Supersedes Handoff 02.
**Date:** 2026-12-03.
**Audience:** The receiving agent who will validate this revision, choose the integration option, and return a go/no-go with an estimate.
**Decision requested:** (1) Is Thin Guard an Axiom-internal MCP guard, a standalone connector, or both? (2) Which existing Axiom path does it reuse: `enforcement.evaluate`, the Python `AgentCommandGuard`, or both? (3) Is the 4–6 week narrow plan credible, or is a Rust guard-core rewrite required? (4) What must be true before implementation starts?

---

## 0. Executive Summary

The external review is **right about the two critical points**:

1. **The target Axiom is OpenDKG/Axiom**, not `astrea-foundation/axiom-desktop`. Handoff 02 spent several sections on the wrong product, an Apache-2.0 upstream patch that does not apply, and a built-in-tool gap that Axiom already addresses through its own agent hooks. This is a fatal premise error and must be removed.
2. **MCP 2026-07-28 is stateless (SEP-2575).** The `initialize`/`notifications/initialized` handshake is gone; every request carries protocol version and capabilities in `_meta`; `server/discover` replaces the capability exchange; server-to-client interactions use Multi Round-Trip Requests (MRTR), not server-initiated requests. Handoff 02's §7.1 and Appendix D describe the legacy lifecycle and would break on a modern server. This must be rewritten.

However, the review is **incomplete or wrong in five important places**:

1. **Axiom already has a guard engine and an enforcement pipeline.** It is not a blank host waiting for a new Rust guard-core. Axiom has:
   - `AgentCommandGuard` — a large local pre-tool guard embedded in every agent hook (secrets, wallets, SSH keys, protected paths, tamper, escalation, 30+ launchers, 15/15 vectors);
   - `AgentHookScript` — runs that guard first, then calls the Blackbox Python guard, and writes `agent-evidence.jsonl`;
   - `enforcement.evaluate` — a same-user named-pipe IPC command that returns a policy verdict and writes a hash-chained `EnforcementReceiptV1`;
   - `Axiom.McpServer` — a read-only analyst MCP server, not a guard.

   The fastest and cleanest design is an **MCP host adapter that feeds Axiom's existing enforcement/evidence pipeline**, not a parallel Rust guard engine. A Rust guard-core rewrite is a separate, larger project.

2. **The Blackbox HTTP verdict route is not the same as Axiom's existing Blackbox path.** Axiom's Python hook imports `plugins.blackbox.guard.hooks` directly and passes `session_id`, `task_id`, `tool_call_id`, `framework` and `workspace`. The HTTP route `/api/guard/verdict` accepts only `tool_name`, `args` and `cwd`, does **not** pass an `agent` identity, and does **not** record. Using it for Axiom would lose per-agent rules and duplicate the audit trail. Use Axiom's existing Python signal or `enforcement.evaluate` first; use the HTTP route only for a standalone `guard-mcp` outside Axiom, with documented limitations.

3. **Self-protection is not already solved by Axiom's installer.** Axiom installs per-user under `%LOCALAPPDATA%\Programs\Axiom`; machine-wide firewall/DNS features require admin, but the app binaries are per-user. A per-user `guard-mcp` is writable by the agent it guards. The better design is to keep policy, pins and receipts in the **Axiom service** (the privileged boundary, reached over the authenticated named pipe) and make `guard-mcp` a thin shim whose hash the service verifies and repairs. A `%ProgramFiles%` install is an option, not an existing feature.

4. **The 4–6 week estimate is only valid for the narrow MCP adapter.** It is credible if Thin Guard reuses Axiom's `AgentCommandGuard`, `enforcement.evaluate`, `agent-evidence.jsonl`, UI and installer, and targets Windows x64 first. If the plan includes a Rust guard-core rewrite, parity with the 3,687-line Python guard, cross-platform packaging, an external ruleset updater, remote MCP, or a new hook installer, the estimate is **8–12+ weeks**.

5. **The MCP correction needs more than the review listed.** The review mentions `_meta`, `server/discover`, deprecated Roots/Sampling/Logging and Tasks/MRTR. A correct proxy also needs:
   - `resultType` (`complete` / `input_required`);
   - MRTR applies to `tools/call`, `prompts/get` and `resources/read`; the client retries with `inputResponses` and echoes `requestState`;
   - `subscriptions/listen` replaces the HTTP GET endpoint and `resources/subscribe`/`unsubscribe`; change notifications (`toolsListChanged`, `promptsListChanged`, `resourcesListChanged`) arrive on that long-lived stream, not as legacy `notifications/tools/list_changed`;
   - `ping`, `logging/setLevel` and `notifications/roots/list_changed` are removed; `notifications/message` only appears when `logLevel` is in `_meta`;
   - Tasks are an official extension (`io.modelcontextprotocol/tasks`) with `tasks/get` and `tasks/update`, no `tasks/list`;
   - error codes were renumbered (`-32020` HeaderMismatch, `-32021` MissingRequiredClientCapability, `-32022` UnsupportedProtocolVersion); a guard error must use the implementation-defined `-32000`..`-32019` range or a custom code that does not collide;
   - `ttlMs`/`cacheScope` are required on list/read/discover results;
   - modern stdio servers **must not** send JSON-RPC requests to the client; legacy servers still do.
   A proxy that assumes the legacy lifecycle, injects `initialize`, or treats `subscriptions/listen` as a normal request will break.

The revised recommendation is:

- **Primary option (Axiom-internal):** build `Axiom.McpGuard`, a small .NET stdio proxy in the Axiom repo, reusing the authenticated named pipe, `enforcement.evaluate`, `agent-evidence.jsonl` and the existing Agents/Guard Health UI. Implement MCP-specific checks (schema pin, server identity, argument/result inspection) in C#; delegate shell-like arguments to the existing Python guard only where needed.
- **Secondary option (standalone product):** build a Rust `guard-mcp` with its own baseline rules and a Blackbox HTTP bridge, and integrate it with Axiom through `enforcement.evaluate`. This is the 8–12 week option; it makes sense only if the product must ship outside Axiom.
- **Do not** rewrite Axiom's 3,687-line Python `AgentCommandGuard` in Rust during this project. Treat that as a separate parity project with its own corpus and benchmark.
- **Cut for v0.1:** external ruleset updater, rustls/TLS, remote MCP HTTP proxy, new agent-hook adapters, full PowerShell AST if reusing the Python guard, and a 10-page Phase 0 memo. Use embedded baseline rules, loopback-only bridge, a 3-day spike and a 2-page decision note.

---

## 1. Review Scorecard

| Review claim | Verdict | What is missing or wrong |
|---|---|---|
| The target is OpenDKG/Axiom v1.5.3, GPL-3.0, not astrea-foundation/axiom-desktop | **Agree** | Current release is **1.5.9 (2026-12-01)**; 1.5.3 is 2026-11-26. Pin the version you target. The architecture points apply to both. |
| No upstream PR/fork for Axiom; Thin Guard is a component inside the Axiom ecosystem | **Agree** | Axiom is GPL-3.0-or-later. An Apache-2.0 upstream patch is the wrong model. A separate-process connector needs a licensing review; a linked component is GPL. |
| Axiom already has native OS firewall, DNS filter, process monitoring and agent pre-tool hooks | **Agree** | It also has `AgentCommandGuard`, `AgentHookScript`, `enforcement.evaluate`, `EnforcementReceiptV1` and `agent-evidence.jsonl`. The review missed that these are the real integration points. |
| Axiom's firewall is a native OS boundary | **Partially agree** | Axiom manages its own Windows Firewall rules with read-back, but it explicitly does **not** claim synchronous pre-connect interception of a brand-new socket before user approval. Do not describe it as a complete pre-connect blocker. |
| MCP 2026-07-28 is stateless; `initialize` removed; `_meta` + `server/discover` | **Agree** | Add `resultType`, MRTR, `subscriptions/listen`, the Tasks extension, removed `ping`/`logging/setLevel`/`roots/list_changed`, error-code renumbering and `ttlMs`/`cacheScope`. |
| A clean modern stdio server rejects `initialize` | **Agree** | A dual-era server may answer `initialize` for legacy clients. The proxy must not force either era. |
| Roots/Sampling/Logging are deprecated; Tasks and MRTR are new | **Agree** | They remain functional during the deprecation window; a dual-era proxy must still pass them for legacy. MRTR applies to `tools/call`, `prompts/get`, `resources/read`, not only tools. |
| `guard-mcp` sees only MCP calls, not built-in shell/file tools | **Agree** | This is why it must be one layer alongside Axiom's existing hooks, never the sole protection claim. |
| Blackbox has no third-party ruleset feed; compatibility goes through the local verdict API | **Partially agree** | True for standalone. Axiom's own hooks call the Blackbox Python guard directly with richer context; `/api/guard/verdict` lacks `agent`/`workspace` and does not record. Use the Axiom path first. |
| Windows needs PowerShell/cmd, Job Objects, `\\?\`, UNC, 8.3, ADS, junction handling | **Agree** | Add device names (`CON`, `NUL`), trailing dots/spaces, drive-relative paths (`C:foo`), PowerShell providers (`Registry::`), WSL paths and case-insensitive comparison. Axiom's existing guard already has a large corpus; reuse it. |
| One-shot CLI on Windows cannot be <5ms; measure binary size | **Agree** | A persistent proxy can be <5ms; a one-shot process cannot. Measure cold/warm separately. `tree-sitter-powershell` source is ~4.77 MB; a <15 MB binary budget must be measured, not assumed. |
| Self-protection must be honest; per-user binary is writable by the agent | **Agree** | The review's proposed fix ("Program Files, which Axiom already solves") is wrong: Axiom currently installs per-user. Use the Axiom service as the policy boundary or add a machine-wide install. |
| No allow cache; HMAC audit log | **Agree** | Integrate with Axiom's `agent-evidence.jsonl` and `EnforcementReceiptV1` instead of inventing a parallel log. |
| Pin the full tool definition and inspect results; handle `tools/list_changed` | **Agree** | Modern servers deliver `toolsListChanged` via `subscriptions/listen`; legacy servers use `notifications/tools/list_changed`. Handle both. |
| Cut external ruleset updater, rustls, and a 1-week Phase 0 memo | **Agree for v0.1** | Embed a baseline ruleset in the binary; use loopback HTTP for Bridge; run a 3-day spike and write a 2-page decision note. Keep the signed-ruleset design for v0.2 if the product needs it. |
| 4–6 weeks for a clean MVP | **Partially agree** | Plausible only for a narrow Axiom-internal MCP adapter reusing the existing guard/service. A Rust guard-core rewrite, cross-platform parity, remote MCP or a new hook installer is 8–12+ weeks. |
| Thin Guard's hosts are coding agents and MCP clients | **Partially agree** | Axiom already hooks 11 coding-agent families. The gap is **MCP servers/tools**, not another hook installer. Do not rebuild Axiom's hook layer. |

---

## 2. Corrected Facts

### 2.1 OpenDKG/Axiom

- **Repository:** <https://github.com/OpenDKG/Axiom>
- **License:** GNU GPL v3.0 or later.
- **Latest release at the time of this revision:** **1.5.9 (2026-12-01)**. The review references 1.5.3 (2026-11-26). The architectural facts below apply to both; pin the target version for tests.
- **Platforms:** Windows x64 primary; Ubuntu 24.04 amd64 and macOS Intel previews. Windows 10 x64 is best-effort.
- **Architecture:** unprivileged Avalonia/WPF UI → authenticated local named pipe → privileged Windows service. The service owns the network inventory, SQLite history, firewall rule coordinator, enforcement receipts and module lifecycle.
- **Network/system layer:** per-app socket inventory, Axiom Shield firewall rules with OS read-back, Privacy Shield DNS filtering, file tracker, optional Blackbox/DKG modules. Axiom explicitly says it does **not** install a kernel driver and does **not** rewrite user ACLs.
- **Agent protection:** installs managed hooks for OpenCode/OpenChamber, Codex, Claude Code, Cursor, GitHub Copilot CLI, Gemini CLI, Windsurf Cascade, Cline, ZCode and DeepSeek Harness. Uses five lifecycle points where supported: session start, user prompt, pre-tool, post-tool, stop. Codex still needs its own `/hooks` trust approval.
- **Existing local guard:** `AgentCommandGuard` is a C# static class that embeds a large Python helper block into every hook. It checks secrets, wallets, SSH keys, protected paths, tamper/guard-disabling, escalation and 30+ launchers before Blackbox is consulted. The changelog reports 15/15 vectors blocked across several harnesses. This is not a blank slate.
- **Existing hook flow:** `AgentHookScript` (Python) reads the host's JSON, runs `_check_command_safety` from `AgentCommandGuard`, then imports `plugins.blackbox.guard.hooks` and calls `guard.on_pre_tool_call` with `session_id`, `task_id`, `tool_call_id`, `framework` and `workspace`. It writes `%LOCALAPPDATA%\Axiom\agent-evidence.jsonl`. Failure is **fail-open** by default; an opt-in `Fail-closed (Strict)` mode records `FAILED_CLOSED` and denies.
- **Existing enforcement pipeline:** `enforcement.evaluate` over the named pipe accepts an `EnforcementEvaluateRequest` and returns an `EnforcementVerdictDto`. The service writes a hash-chained `EnforcementReceiptV1`. `HostEnforcementAdapter` maps a host pre-action event to the request and turns a block verdict into a host-specific deny payload. The request carries `AgentId`, `SessionId`, `HostAdapter`, `Kind`, `Target`, `ProcessPath`, `GuardAvailable`, `GuardBlock`, `GuardSignalId`, `CommunityOnly` and `HostSupportsDeny`.
- **Existing MCP server:** `Axiom.McpServer` is a read-only analyst that exposes Axiom's observations and DKG memory tools. It is a PR A foundation, not installer-integrated, and it has no write tools. It is **not** a guard proxy and should not be confused with one. Its documented smoke test uses the legacy `initialize` flow; audit it for dual-era support separately.
- **Installer:** per-user desktop binaries under `%LOCALAPPDATA%\Programs\Axiom`; machine-wide firewall/DNS enforcement requires administrator elevation for the service. The installer does not currently place the app in `%ProgramFiles%`.

### 2.2 MCP 2026-07-28

- **SEP-2575 “Make MCP Stateless”** is Final. The 2026-07-28 revision:
  - removes the `initialize`/`notifications/initialized` handshake;
  - removes protocol-level sessions and `Mcp-Session-Id` from Streamable HTTP;
  - requires every request to carry protocol version and client capabilities in `_meta` (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`); client identity is SHOULD; server identity is SHOULD in each result's `_meta`;
  - adds `server/discover`, which modern servers MUST implement;
  - returns `UnsupportedProtocolVersionError` (`-32022`) with a `supported` list on a version mismatch;
  - removes the HTTP GET endpoint and `resources/subscribe`/`unsubscribe`, replacing them with `subscriptions/listen`;
  - removes `ping`, `logging/setLevel` and `notifications/roots/list_changed`;
  - moves tasks to the official `io.modelcontextprotocol/tasks` extension (`tasks/get`, `tasks/update`; no `tasks/list`);
  - introduces Multi Round-Trip Requests (`InputRequiredResult` with `inputRequests`, optional `requestState`; client retries with `inputResponses`);
  - requires `resultType` (`complete` or `input_required`) on all results; clients treat a missing field from an earlier protocol as `complete`;
  - requires `ttlMs` and `cacheScope` on `server/discover`, `tools/list`, `prompts/list`, `resources/list`, `resources/read` and `resources/templates/list`;
  - deprecates Roots, Sampling, Logging, HTTP+SSE and OAuth Dynamic Client Registration. Deprecated features remain functional during the deprecation window.
- **Modern vs legacy vs dual-era:** a modern-only server rejects `initialize`; a legacy-only client cannot fall forward; a dual-era server selects behavior from how the client opens. The stdio compatibility probe is `server/discover`: a `DiscoverResult` means modern; a recognized modern error (such as `UnsupportedProtocolVersionError`) means modern with a version retry; any other error or timeout means legacy, then fall back to `initialize`. Do not key the fallback to one specific error code.
- **Modern stdio:** the server MUST NOT write JSON-RPC requests to stdout. Server-to-client interactions are carried in `InputRequiredResult` replies. Legacy servers still send server-initiated requests (`roots/list`, `sampling/createMessage`, `elicitation/create`), and the proxy must pass them through.
- **Change notifications:** modern clients open a `subscriptions/listen` request and opt in to `toolsListChanged`, `promptsListChanged`, `resourcesListChanged` and `resourceSubscriptions`; notifications carry `io.modelcontextprotocol/subscriptionId` in `_meta`. Legacy clients receive `notifications/tools/list_changed`. A proxy must handle both.
- **Out of scope for v0.1:** Streamable HTTP remote MCP, OAuth, `subscriptions/listen` over HTTP, SSE resumability and tasks inspection. Local stdio only.

### 2.3 Agent Blackbox

- Current documented version: **1.7.3 (2026-11-30)**.
- The local verdict API used by non-Hermes runtimes:
  - `POST http://127.0.0.1:9700/api/guard/verdict`
  - `POST http://127.0.0.1:9700/api/guard/after`
  - body: `{"tool_name": "...", "args": {...} or "...", "cwd": "..."}`
  - header: `X-Blackbox-Token` from `GET /api/session`
  - 512 KiB body cap; 503 when unavailable; no recording by the route; no `agent` parameter.
- Axiom's existing hook does **not** use this HTTP route; it imports the Blackbox Python guard directly and passes richer context. That is why the HTTP route is a fallback for a standalone proxy, not the primary Axiom integration.
- Blackbox's self-protection blocks agents from reading its session token or calling its settings/protection/agent-hook routes. A child MCP process launched by a host is not necessarily treated the same way; test it inside and outside Blackbox's sandbox before relying on it.
- The HTTP route is not listed in Blackbox's changelog public-surface list. Treat it as an internal API: capability-probe, pin a tested version range, and fall back to local rules on 404/503/timeout.

---

## 3. Revised Product Definition

### 3.1 What Thin Guard Is Now

**An MCP guard adapter for Axiom** that protects the gap Axiom's existing agent hooks do not fully cover: local stdio MCP servers and their tool calls, tool schemas, arguments and results.

It is **not**:
- a replacement for Axiom's `AgentCommandGuard`;
- a replacement for Blackbox;
- a new OS firewall, DNS filter or process monitor;
- a new agent-hook installer for the 11 harnesses Axiom already supports;
- a full sandbox;
- a threat-intelligence product in Lite mode.

It **is**:
- a transparent stdio MCP proxy;
- a schema/server identity pinning layer;
- an MCP argument/result inspection layer;
- an adapter that feeds Axiom's existing enforcement and evidence pipeline;
- an optional Bridge to Blackbox for verified threat intelligence.

### 3.2 Coverage Matrix

| Surface | Axiom today | Thin Guard v0.1 | Notes |
|---|---|---|---|
| Coding-agent built-in tools (shell, file, VS Code tools, etc.) | ✅ hooks + `AgentCommandGuard` + Blackbox | ❌ no new hook adapter | Do not duplicate Axiom's 11 harnesses |
| Axiom OS network/DNS/firewall | ✅ Axiom Shield / Privacy Shield | ❌ out of scope | Do not rebuild |
| Local stdio MCP servers/tools | ⚠️ host-dependent; Axiom's hooks may see some calls but not MCP schemas/args | ✅ `Axiom.McpGuard` | Primary gap |
| Remote Streamable HTTP MCP | ⚠️ host-dependent | ❌ v0.1 out of scope | Later proxy; OAuth complexity |
| MCP tool schema drift / server binary change | ❌ not covered by Axiom | ✅ pin + approval | Core value |
| MCP tool result secrets/injection | ❌ not covered by Axiom | ✅ inspect/redact/flag | Core value |
| Axiom's own read-only `Axiom.McpServer` | ✅ analyst server | ❌ not a guard | Audit it for modern MCP separately |
| Prompt injection in model input/output | ✅ where hooks see it | ❌ not in v0.1 | Axiom/Blackbox domain |

### 3.3 Non-Goals for v0.1

- No Rust guard-core rewrite of `AgentCommandGuard`.
- No new agent-hook adapters for Claude/Codex/Cursor/etc.
- No remote MCP HTTP proxy or OAuth.
- No external ruleset updater or TUF infrastructure; embed baseline rules.
- No localhost dashboard; use Axiom's existing Agents/Guard Health pages.
- No kernel sandbox, MDM/SIEM, telemetry.
- No automatic rewriting of MCP client configs without explicit user action.

---

## 4. Architecture Options

### Option A — `Axiom.McpGuard` (recommended for Axiom-internal v0.1)

A new .NET console app in the Axiom repo:

```text
MCP client (Claude Code, Codex, Cursor, OpenCode, etc.)
  │ stdio JSON-RPC
  ▼
Axiom.McpGuard.exe
  ├─ dual-era MCP parser/pass-through
  ├─ schema/server identity pin store
  ├─ MCP argument/result inspection
  ├─ calls Axiom service over \\.\pipe\Axiom.Service.v1
  │    └─ enforcement.evaluate → verdict + EnforcementReceiptV1
  ├─ writes agent-evidence.jsonl (same schema/feed as hooks)
  └─ optional Blackbox signal via Axiom's existing path
```

**Why this is the best fit:**
- Reuses Axiom's authenticated named pipe, enforcement verdicts, receipts, evidence feed, UI and installer.
- Keeps policy/pins in the privileged service boundary; the shim can be thin and hash-checked.
- No new Rust toolchain, no duplicate IPC implementation, no separate installer/signing pipeline.
- Fits GPL-3.0-or-later naturally.
- The Agents page can show `MCP GUARD: HOOKED / DEGRADED / PIN REQUIRED / BLOCKED`, reusing the existing state vocabulary.

**Open sub-decision:** the existing `EnforcementEvaluateRequest` carries one `Target` and no MCP schema/argument hash. Either:
- add optional additive fields (`McpServerId`, `McpToolName`, `ToolSchemaHash`, `ArgumentsHash`, `ServerExecutableHash`, `PinRevision`, `McpProtocolEra`), keeping IPC version 1 and advertising the updated command via capabilities; or
- add a new `mcp.evaluate` command with its own DTO, to avoid changing the existing enforcement contract.

Prefer the additive fields if the service's policy evaluator can consume them without a new code path; otherwise use a new command.

### Option B — Rust `guard-mcp` (standalone product)

The Handoff 02 design, corrected:

- Rust stdio proxy with its own baseline rules;
- Blackbox HTTP bridge when present;
- Axiom integration through `enforcement.evaluate` IPC;
- separate installer/signing, cross-platform builds.

**When to choose it:** the product must ship to third-party hosts outside Axiom, or Axiom wants a portable guard core independent of .NET/Python.

**Cost:** duplicates Axiom's path/secret/shell logic unless it calls Axiom; implements the named-pipe protocol in Rust; adds a second installer/signing surface; 8–12+ weeks for parity and cross-platform hardening.

### Option C — Hybrid

C# shim + Rust core via FFI or a local helper. Rejected for v0.1: two toolchains, two build systems, FFI/ABI risk, and no clear benefit over Option A for an Axiom-internal component.

### Recommendation

**Option A for v0.1**, because the target is Axiom and Axiom already has the service, guard, evidence, UI and enforcement. Revisit Option B only if standalone distribution is a product requirement.

---

## 5. MCP Conformance Specification (Corrected)

### 5.1 Era Model

| Area | Legacy 2025-11-25 | Modern 2026-07-28 | Proxy behavior |
|---|---|---|---|
| Handshake | `initialize` → `notifications/initialized` | None; `_meta` on every request | Pass through; **never inject** `initialize`; observe the first frame |
| Discovery | None | `server/discover` MUST; `DiscoverResult` | Pass through; optionally cache the result for era/pin |
| Version mismatch | n/a | `UnsupportedProtocolVersionError` `-32022` with `supported` | Pass through; do not rewrite the client's retry |
| Server→client | Server-initiated requests (`roots/list`, `sampling/createMessage`, `elicitation/create`) | MRTR: `InputRequiredResult` with `inputRequests`, optional `requestState`; client retries with `inputResponses` | Pass through both; inspect only the final `complete` result; do not treat `input_required` as final |
| List changes | `notifications/tools/list_changed` | `subscriptions/listen` stream with `toolsListChanged` | Handle both; invalidate the pin |
| Results | No `resultType` | `resultType` required (`complete`/`input_required`); missing = `complete` for legacy | Tolerate missing; inspect `complete` only |
| Cache fields | None | `ttlMs`/`cacheScope` on list/read/discover | Pass through; not security-critical |
| Removed methods | `ping`, `logging/setLevel`, `notifications/roots/list_changed` exist | Removed; `logLevel` in `_meta`; `notifications/message` only if requested | Pass through; do not rely on them |
| Tasks | None | `io.modelcontextprotocol/tasks` extension; `tasks/get`, `tasks/update`; no `tasks/list` | Pass through; v0.1 does **not** inspect task results; record a visible limitation |
| Error codes | Implementation-defined | `-32020` HeaderMismatch, `-32021` MissingRequiredClientCapability, `-32022` UnsupportedProtocolVersion; `-32000`..`-32019` implementation-defined | Guard errors use `-32000`..`-32019` (e.g. `-32001`) with a `data.guard` object; never use `-32020+` |
| HTTP transport | Streamable HTTP + GET/SSE | No sessions, no GET, no SSE resumability; `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` headers | Out of scope v0.1 |

### 5.2 Proxy Behavior Rules

1. **Transparent by default.** Do not rewrite methods, IDs, `_meta`, `resultType` or error codes. The proxy is a guard, not a protocol translator.
2. **No forced handshake.** A modern client must not receive an injected `initialize`. A legacy client's `initialize` must pass through. If era detection is needed, use the spec probe:
   - send `server/discover` with the preferred modern version in `_meta`;
   - `DiscoverResult` → modern;
   - recognized modern error (`-32022`) → modern, use a supported version;
   - any other error or timeout → legacy, fall back to `initialize`;
   - cache the era for the process lifetime; re-probe if the assumption fails.
   - If probing would interfere with the client, observe the first frame instead and do not probe. Do not buffer indefinitely; set a short timeout.
3. **`subscriptions/listen` is long-lived.** Do not treat it as a request that completes after one response. Forward its notifications, correlate `_meta.io.modelcontextprotocol/subscriptionId`, and invalidate the pin on `toolsListChanged`. Do not close it on a normal `tools/call`.
4. **MRTR is not an error.** A `tools/call` (or `prompts/get`/`resources/read`) may return `resultType: "input_required"` with `inputRequests`. Forward it to the client; the client retries the original request with `inputResponses` and the exact `requestState`. Inspect only the retry's final `complete` result. Do not cache the interim result as the tool output.
5. **Legacy server requests still exist.** For a 2025-11-25 server, the client may receive `roots/list`, `sampling/createMessage` or `elicitation/create` requests. Pass them through and preserve IDs. Do not apply the modern "server must not send requests" rule to a legacy server.
6. **Tasks are pass-through in v0.1.** If the server advertises the tasks extension and returns a task handle, forward it. Do not claim to inspect the eventual `tasks/get` result; record `guardStatus: "task_passthrough"` and show the limitation in the UI.
7. **Error contract:** when the guard blocks a `tools/call`, return a JSON-RPC error with an implementation-defined code (e.g. `-32001`), a message that names the rule ID and reason, and `data` containing `ruleIds`, `severity`, `mode`, `serverId`, `tool`, and a docs link. Do not include secrets, full paths or raw arguments.
8. **stdout purity:** only JSON-RPC frames on stdout; all logs go to stderr or the Axiom evidence file.
9. **Process lifecycle:** Windows Job Object with `KILL_ON_JOB_CLOSE`; Unix process group with SIGTERM→SIGKILL; close stdin to request graceful shutdown; never orphan the server.
10. **Message limits:** 16 MiB frame cap; 512 KiB argument inspection cap; depth 32; max 100,000 nodes; fail closed on `tools/call` if the frame is malformed or too large. Do not stall on a 900k-character payload.

### 5.3 Schema and Server Identity Pinning

Pin per server:

```json
{
  "serverId": "project-tracker",
  "executable": "C:\\Tools\\project-tracker\\server.exe",
  "executableSha256": "...",
  "args": ["--stdio"],
  "argsSha256": "...",
  "cwd": "C:\\work",
  "envKeys": ["PATH", "HOME"],
  "protocolEra": "2026-07-28",
  "tools": [
    {
      "name": "read_file",
      "definitionSha256": "...",
      "approvedAt": "2026-12-03T...",
      "approvedBy": "user"
    }
  ]
}
```

- Hash the **full** definition: name, title, description, `inputSchema`, `outputSchema`, annotations, icons.
- On `tools/list`, compare all pages (follow `nextCursor`) as a set; order is not security-relevant.
- On schema change, added/removed tool, `notifications/tools/list_changed` or `toolsListChanged`, mark the tool unapproved and block `tools/call` until the user approves.
- On server executable/args/cwd change, invalidate all pins and require re-approval. Hash the executable file, not just its path.
- Namespace by server ID; reject cross-server tool-name shadowing.
- Store pins in the Axiom service (preferred) or a service-protected file; do not let a user-level shim alone own the pin.

### 5.4 Argument and Result Inspection

- Parse `arguments` as an object; reject non-objects for `tools/call`.
- Recursively extract path-like, command-like, URL-like and content-like fields with bounds (depth 32, 100k nodes).
- Canonicalize every path against `cwd`; handle Windows/macOS/Linux edge cases; fail closed on unresolved high-risk paths.
- For shell-like tools, parse the command with the existing Axiom guard or a bounded shell parser; do not build a full PowerShell AST in v0.1 if the Python guard already covers it.
- Secret detection: provider prefixes, BIP-39 with checksum, private keys, Basic/Bearer/Digest, `curl -u`, URL userinfo, short/quoted passwords; placeholder filter.
- Result inspection: only `resultType: "complete"`; inspect text/resource content; flag prompt injection; redact secrets; cap output size; do not rewrite binary blobs.
- If inspection fails, pass the result through with a `guard: inspection_failed` annotation; do not corrupt the protocol.

---

## 6. Axiom Integration

### 6.1 Enforcement Path

Preferred flow for an MCP `tools/call`:

1. `Axiom.McpGuard` parses the call, checks pin/schema and extracts a normalized target (path, URL, command, tool name).
2. It performs MCP-specific local checks (secret, path, command, result).
3. It calls Axiom service `enforcement.evaluate` with:
   - `AgentId` = the host's agent id or `mcp:<serverId>`;
   - `HostAdapter` = `mcp-guard`;
   - `Kind` = Axiom's action kind (e.g. `readFile`, `writeFile`, `runCommand`, `network`, `mcpTool`);
   - `Target` = the normalized target; `ProcessPath` = the MCP server executable;
   - `GuardAvailable`/`GuardBlock`/`GuardSignalId` from Blackbox if available;
   - `HostSupportsDeny` = true only if the proxy can actually return a deny to the host.
4. The service evaluates its policy, writes an `EnforcementReceiptV1`, and returns `EnforcementVerdictDto`.
5. The proxy enforces `block` only when `CanEnforce` is true and the host can honor the deny; otherwise record `observation`/`audit` and do not claim a block.
6. The proxy writes a matching `agent-evidence.jsonl` entry (`MCP_TOOL_CALL`, `MCP_SCHEMA_DRIFT`, `MCP_RESULT_FLAGGED`, etc.) so Axiom's Agents page shows it.

**Important:** `EnforcementEvaluateRequest` currently has no fields for schema hash, argument hash, MCP server ID or protocol era. Either add optional fields or a new `mcp.evaluate` command. This is a Phase 0 decision, not an implementation detail to guess.

### 6.2 Blackbox Signal

- For Axiom-internal MCP guard, prefer obtaining the Blackbox signal through Axiom's existing Python bridge or a small service call that uses the same `plugins.blackbox.guard.hooks` path. This preserves `session_id`, `workspace`, `framework` and per-agent rules.
- If the proxy must call Blackbox itself, use `/api/guard/verdict` with:
  - token from `GET /api/session`, header `X-Blackbox-Token`;
  - 250 ms timeout;
  - 503/404/timeout → fall back to local rules;
  - no `agent` parameter, so document that per-agent rules may not apply;
  - record the result in `agent-evidence.jsonl`, because the route does not record.
- Do not read Blackbox's compiled ruleset from disk; it is an internal format and may be protected.

### 6.3 Evidence and UI

- Use the existing `agent-evidence.jsonl` schema and feed. Suggested additions (additive, backward-compatible):
  - `eventType`: `MCP_TOOL_CALL`, `MCP_SCHEMA_DRIFT`, `MCP_PIN_APPROVED`, `MCP_RESULT_FLAGGED`, `MCP_GUARD_FAILED`;
  - `serverId`, `mcpTool`, `schemaHash`, `protocolEra`, `pinRevision`.
- Use the existing Agents page and Guard Health page:
  - a `MCP GUARD` card with states `OFF`, `HOOKED`, `DEGRADED`, `PIN REQUIRED`, `BLOCKED`;
  - a pin approval dialog for new/changed tools;
  - a "Protect this MCP server" action that prints/registers the wrapper command;
  - an honest line when the host cannot be verified or the guard is fail-open.
- Do not add a second dashboard or a new evidence file.

### 6.4 Self-Protection

- Keep policy, pins, receipts and the guard decision in the **Axiom service**; `Axiom.McpGuard` is a shim.
- The service verifies the shim version/hash and reports `DEGRADED` or repairs it via the installer.
- A user-level shim can still be replaced by an agent with the same user rights; document this. Machine-wide install under `%ProgramFiles%` with admin ACLs is an option, not the current default.
- Do not claim "the agent cannot disable the guard" for a per-user install.

### 6.5 Axiom's Own MCP Server

`Axiom.McpServer` is a read-only analyst server; its documented smoke test uses `initialize` then `tools/list`. Audit it for 2026-07-28:
- add `server/discover`;
- accept/validate `_meta` on modern requests;
- emit `resultType: "complete"`;
- handle MRTR only if it has no server-to-client requests (it likely has none);
- add `ttlMs`/`cacheScope` where applicable.
This is a separate task from the guard proxy, but it belongs in the same MCP modernization epic. A modern client should not fail against Axiom's own server.

---

## 7. Scope Cuts for v0.1

| Item in Handoff 02 | Decision | Reason |
|---|---|---|
| External signed ruleset updater + TUF | **Cut** | Embed a baseline ruleset in the binary; Axiom releases already update it. Add a signed ruleset feed in v0.2 only if needed. |
| rustls/reqwest for Bridge | **Cut** | Bridge is loopback HTTP. Use a minimal HTTP/1.1 client; no TLS. |
| Remote MCP HTTP proxy | **Cut** | OAuth, `subscriptions/listen` over HTTP, headers and SSE are a separate project. |
| New agent-hook adapters | **Cut** | Axiom already installs 11 harnesses. Do not duplicate. |
| Full PowerShell AST in a new Rust core | **Cut/reuse** | Axiom's existing Python guard already parses PowerShell; an MCP proxy only needs shell parsing for shell-like MCP tools. Measure tree-sitter-powershell size before adding it. |
| 1-week Phase 0 memo | **Cut to 3-day spike + 2-page note** | Resolve the real unknowns with code, not a long report. |
| Rust guard-core rewrite | **Defer** | Separate parity project; not part of the 4–6 week MCP adapter. |
| Localhost dashboard | **Cut** | Use Axiom's existing UI. |
| Remote ruleset/telemetry | **Cut** | No telemetry; local-first. |

**Keep from Handoff 02:** threat model, path/secret/shell invariants, full tool-definition pinning, result inspection, HMAC/receipt audit, MCP proxy lifecycle, adversarial corpus, performance budgets, fail-closed semantics for `tools/call`.

---

## 8. Phase Plan

### Phase 0 — 3-Day Spike (no production code)

**Day 1 — Axiom integration reality check**
- Build a tiny IPC client that calls `enforcement.evaluate` from a child process.
- Verify: verdict shape, `CanEnforce`, `HostSupportsDeny`, receipt written, service unavailable behavior.
- Compare with the existing Python `AgentHookScript` path: what does it pass to Blackbox? What would be lost if the MCP shim used `/api/guard/verdict`?
- Decide: `enforcement.evaluate` extension vs new `mcp.evaluate` command.

**Day 2 — Dual-era MCP pump**
- Build a 150–300 line C# (or Rust) stdio pump.
- Test against a legacy 2025-11-25 mock server and a modern 2026-07-28 mock server.
- Verify: no injected `initialize`; `server/discover`; `_meta`; `resultType`; `subscriptions/listen`; MRTR `input_required`/`inputResponses`; legacy server requests.
- Verify the pump does not break when the server rejects `initialize`.

**Day 3 — Language, size and latency**
- Prototype the proxy in C# (reuse Axiom IPC) and, if Option B is still on the table, in Rust.
- Measure: cold start, 1 KiB/512 KiB p99, binary size, memory, Windows Job Object cleanup.
- If Rust: measure tree-sitter-bash + tree-sitter-powershell size; compare with a targeted tokenizer.
- Write a **2-page decision note**: chosen option, measured numbers, blockers, go/no-go.

**Exit criteria:** at least one modern and one legacy mock server pass through the pump; `enforcement.evaluate` is proven callable; the language choice is justified by numbers; no unresolved blocker.

### Phase 1 — MCP Proxy Skeleton (1–1.5 weeks)

- Dual-era pass-through, JSON-RPC framing, limits, stdout purity.
- Schema/identity pin store and `tools/list` comparison.
- `subscriptions/listen` and legacy `list_changed` handling.
- Windows Job Object / Unix process group.
- Unit and integration tests with mock servers.

### Phase 2 — Inspection + Axiom Enforcement (1–1.5 weeks)

- Path/secret/command extraction; canonicalization.
- Result inspection (secrets, injection, size).
- `enforcement.evaluate` / `mcp.evaluate` integration; verdict enforcement; receipts.
- `agent-evidence.jsonl` entries.
- Fail-open/fail-closed policy consistent with Axiom.

### Phase 3 — UI, Installer, Pins (1 week)

- Agents page `MCP GUARD` card; Guard Health rows; pin approval dialog.
- `Protect this MCP server` flow (print/register wrapper; no silent edits).
- Shim hash verification; `DEGRADED`/repair states.
- Installer/uninstaller updates.

### Phase 4 — Adversarial Tests + Hardening (1 week)

- Dual-era mock server suite: MRTR, subscriptions, tasks, schema drift, server replacement, huge args, malformed frames, crash, cancellation.
- Axiom IPC: unavailable, 503, replay, invalid request, fail-open/closed.
- Performance/soak; Windows path corpus; secret corpus.
- Docs, threat model, coverage matrix, release notes.

**Total:** 4–6 weeks for Option A, Windows-first, reusing Axiom's guard/service/UI. **8–12+ weeks** for Option B or a Rust guard-core rewrite.

---

## 9. Test Plan

### 9.1 MCP Protocol

- Legacy server: `initialize`/`initialized`, `tools/list`/`tools/call`, `notifications/tools/list_changed`, server-initiated `roots/list`/`sampling`/`elicitation`.
- Modern server: `server/discover`, `_meta` on every request, `resultType`, `tools/list`/`tools/call`, `subscriptions/listen` with `toolsListChanged`, MRTR `input_required` → `inputResponses` retry.
- Dual-era server: both.
- Modern-only server rejecting `initialize`.
- Version mismatch `-32022` and retry with a supported version.
- Malformed/oversized frames; duplicate IDs; out-of-order responses; cancellation; progress.
- Tasks extension pass-through; verify the limitation is visible.
- Remote HTTP: out of scope; assert the proxy rejects it rather than pretending to support it.

### 9.2 Schema/Identity

- Full definition hash including description/annotations.
- Added/removed/changed tool; pagination; `toolsListChanged`; legacy `list_changed`.
- Server executable hash change; args/cwd change; two servers with the same tool name.
- Pin approval/denial; pin file tamper; service-protected pin store.

### 9.3 Inspection

- Protected paths: Windows `\\?\`, UNC, 8.3, ADS, junction, device names, trailing dots/spaces, drive-relative; macOS `/private`, case/Unicode; Linux symlink/`..`/`/proc/self/root`.
- Secrets: AWS/GCP/Azure/GitHub/GitLab/OpenAI/Anthropic/Stripe/Slack, private keys, BIP-39 CRLF, Basic/Bearer/Digest, `curl -u`, URL userinfo, short/quoted passwords, placeholders.
- Shell-like MCP tools: quoting/escaping, brace expansion, `sh -c`, `bash -c`, `eval`, base64, PowerShell `-EncodedCommand`, `cmd /c`.
- Results: secret leakage, prompt injection, huge output, binary blob.

### 9.4 Axiom Integration

- `enforcement.evaluate` available/unavailable; `CanEnforce` true/false; `HostSupportsDeny` true/false; receipts; replay rejection.
- `agent-evidence.jsonl` schema compatibility; UI states.
- Fail-open default vs opt-in fail-closed; `DEGRADED` not "protected".
- Shim tamper detection/repair; per-user caveat.

### 9.5 Performance

- Cold start; warm 1 KiB/512 KiB p99; memory; 24h soak; Windows Defender enabled.
- Binary size (per architecture); if Rust, tree-sitter grammar size.

### 9.6 Release

- GPL-3.0-or-later compliance; source availability; third-party notices.
- Code signing/notarization; checksums; SBOM.
- Clean Windows 11 VM E2E with Axiom 1.5.9 (or pinned target) and a real MCP client.

---

## 10. Open Questions / Decisions Needed

1. **Product shape:** Axiom-internal `Axiom.McpGuard` (Option A) or standalone Rust `guard-mcp` (Option B)? This determines the estimate and the language.
2. **Target version:** 1.5.9 (current) or 1.5.3 (review reference)? Pin one for tests.
3. **Enforcement contract:** extend `EnforcementEvaluateRequest` with MCP fields, or add a new `mcp.evaluate` IPC command?
4. **Blackbox signal:** use Axiom's existing Python `plugins.blackbox.guard.hooks` path, or the HTTP `/api/guard/verdict` route? The former has richer context; the latter is simpler for a standalone proxy.
5. **Self-protection:** service-hosted policy + shim hash, machine-wide `%ProgramFiles%` install, or per-user advisory? Do not claim more than the chosen boundary supports.
6. **Axiom's own MCP server:** does `Axiom.McpServer` need dual-era support in the same release? If a modern client connects, the legacy-only smoke test is not enough.
7. **Tasks extension:** pass through with a visible limitation, or block tasks until inspected? v0.1 recommendation: pass through, do not inspect, label it.
8. **Remote MCP:** explicitly out of scope, or a later HTTP proxy with OAuth and `subscriptions/listen`? Recommend later.
9. **Language:** C# for Axiom fit and IPC reuse, or Rust for portability/size? Measure both in Phase 0.
10. **Licensing:** GPL-3.0-or-later for an Axiom component; legal review for a separately distributed connector.

---

## 11. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Duplicating Axiom's existing guard and diverging | High | Reuse `AgentCommandGuard`/Blackbox; add only MCP-specific checks |
| Modern MCP proxy breaks on `subscriptions/listen`/MRTR/tasks | High | Dual-era mock suite; pass-through first; inspect only final `complete` results |
| Losing per-agent context via HTTP bridge | Medium | Use Axiom's Python/Blackbox path or extend the IPC request |
| User-level shim tampering | High | Service-hosted policy/pins; hash verification; honest per-user label |
| Scope creep into Rust guard-core rewrite | High | Separate project; v0.1 reuses existing guard |
| GPL/licensing surprise | Medium | GPL-3.0-or-later for the component; legal review for standalone |
| Axiom's own MCP server stays legacy-only | Medium | Separate dual-era audit in the same epic |
| Overclaiming "protected" states | High | Use Axiom's `HOOKED`/`DEGRADED`/`AUDIT ONLY` honesty vocabulary; never equate installed with verified |

---

## Appendix A — Review Response in One Page

**The review is right about:** the target product, the fatal premise error, MCP 2026-07-28 statelessness, the limits of `guard-mcp`, the Blackbox ruleset-vs-API distinction, Windows realities, self-protection honesty, no allow cache, HMAC audit, full tool-definition pinning and result inspection, and the v0.1 scope cuts.

**The review misses:** Axiom's existing `AgentCommandGuard`, `AgentHookScript`, `enforcement.evaluate`, `EnforcementReceiptV1` and `agent-evidence.jsonl`; the per-user installer's self-protection gap; the richer Blackbox Python path vs the HTTP route; the need for `subscriptions/listen`, `resultType`, MRTR scope, tasks, removed methods and new error codes; the effect of MCP 2026-07-28 on Axiom's own `Axiom.McpServer`; and the difference between a 4–6 week MCP adapter and an 8–12 week Rust guard-core rewrite.

**Recommended path:** build `Axiom.McpGuard` as an Axiom-internal .NET stdio proxy that reuses the service, enforcement receipts, evidence feed and UI; keep the policy/pins in the service; add only MCP-specific schema, argument and result checks; use the existing Python guard/Blackbox for agent-level decisions; defer the Rust standalone connector and external ruleset updater to v0.2. Validate with a 3-day spike before committing.

---

## Appendix B — Sources

**OpenDKG/Axiom**
- Repository: <https://github.com/OpenDKG/Axiom>
- README: <https://github.com/OpenDKG/Axiom/blob/main/README.md>
- Releases: <https://github.com/OpenDKG/Axiom/releases> (1.5.9 latest at check; 1.5.3 referenced by the review)
- Overview: `docs/AXIOM_OVERVIEW.md`
- MCP server: `docs/MCP.md`
- Architecture: `docs/ARCHITECTURE.md`
- Security model: `docs/SECURITY_MODEL.md`
- Existing guard: `src/Axiom.Contracts/Blackbox/AgentCommandGuard.cs`
- Hook flow: `src/Axiom.Presentation/AgentHookScript.cs`
- Enforcement DTOs: `src/Axiom.Contracts/Ipc/EnforcementDtos.cs`
- Enforcement service: `src/Axiom.Service/EnforcementController.cs`
- Host adapter: `src/Axiom.Core/Enforcement/HostEnforcementAdapter.cs`
- IPC commands: `src/Axiom.Contracts/Ipc/IpcProtocol.cs`

**MCP**
- 2026-07-28 changelog: <https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- Versioning/lifecycle: <https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle>
- stdio transport: <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio>
- MRTR: <https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr>
- SEP-2575: <https://modelcontextprotocol.io/seps/2575-stateless-mcp>

**Agent Blackbox**
- README: <https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/README.md>
- Changelog: <https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/CHANGELOG.md>
- Verdict route: `plugins/blackbox/dashboard/guard_routes/__init__.py`
- Token boundary: `plugins/blackbox/kernel/browser_boundary/__init__.py`
- Tool verdict: `plugins/blackbox/guard/hooks.py`

---

## Appendix C — Axiom Evidence Schema (existing fields)

`%LOCALAPPDATA%\Axiom\agent-evidence.jsonl` entries from `AgentHookScript`:

```json
{
  "timestampUtc": "2026-12-03T...",
  "framework": "claude",
  "eventType": "GUARD_BLOCKED",
  "tool": "Read",
  "decision": "block",
  "guardStatus": "blocked",
  "durationMs": 12,
  "errorCode": "",
  "session": "...",
  "call": "..."
}
```

Additive fields for MCP:

```json
{
  "eventType": "MCP_TOOL_CALL",
  "serverId": "project-tracker",
  "mcpTool": "read_file",
  "schemaHash": "sha256:...",
  "protocolEra": "2026-07-28",
  "pinRevision": 3
}
```

Keep the existing fields so the Agents page and filters continue to work.

---

## Appendix D — Definition of Done for This Revision

The receiving agent must return:

1. A chosen option (A, B, or A+B) with a measured justification.
2. A Phase 0 memo (≤2 pages) covering:
   - Axiom `enforcement.evaluate` behavior and the chosen MCP fields/command;
   - dual-era MCP pump results (modern + legacy + MRTR + subscriptions);
   - language/size/latency measurements;
   - Blackbox signal path decision;
   - self-protection decision;
   - go/no-go and a revised estimate.
3. A test plan that includes the dual-era MCP suite, Axiom evidence compatibility and GPL compliance.
4. A list of blockers, if any.

Do not write production code before the Phase 0 memo is accepted.
