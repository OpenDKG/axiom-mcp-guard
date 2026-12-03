# Handoff 02: Axiom Thin Guard & MCP Connector (Revised, Evidence-Based)

**Status:** Draft for analysis and go/no-go. This is not an implementation order yet.
**Supersedes:** `01 Handoff Axiom Thin Guard Connector.md`.
**Date:** 2026-12-03.
**Audience:** The receiving agent/engineer who will validate the assumptions below, choose the host integration surface, and return a go/no-go decision with a revised estimate.
**Decision requested:** (1) Is the revised scope viable? (2) Which host integration is acceptable? (3) Is the Blackbox bridge API stable enough to depend on? (4) What must be true before implementation starts?

---

## 0. TL;DR

Handoff 01 has the right product instinct — a small, fast, offline guard that complements Agent Blackbox instead of rebuilding its DKG stack — but it is **not implementation-ready**. Its two largest defects are:

1. **There is no host integration contract.** A stdio MCP wrapper protects only MCP servers. Axiom's built-in shell, file, browser and network tools are not MCP calls, so the acceptance criterion "Axiom installs and runs protected in <10s" cannot be met by the proposed architecture. Axiom's native policy engine has no public external-guard plugin API; covering built-in tools needs an upstream patch or a different mechanism.
2. **"Blackbox-compatible" is defined as a custom signed ruleset bundle.** That is not how Blackbox works and no third-party ruleset feed is documented. Blackbox already exposes a local verdict API used by its OpenClaw bridge (`POST /api/guard/verdict` and `/api/guard/after`, authenticated with `X-Blackbox-Token`). The correct bridge is to call that API when Blackbox is installed, not to reimplement its rules.

The revised recommendation is:

- Build a **Rust guard core** with deterministic guardrails and a **transparent MCP stdio proxy**.
- Position Lite as **"deterministic guardrails + supply-chain pinning + local audit"**, not as threat intelligence.
- Add **Bridge mode** that delegates verdicts to a locally installed Blackbox 1.7.x via its verdict API; fall back to Lite only when Blackbox is absent or returns 503.
- For Axiom, ship the MCP wrapper first and explicitly mark built-in tools as **uncovered** until an upstream Axiom integration (small Apache-2.0 patch) is accepted.
- Run a **one-week Phase 0 spike** before committing. Gate implementation on measured facts, not on the claims in Handoff 01.

A hardened MVP is realistically **8–12 weeks** for one developer plus an AI agent. A demo/prototype is **2–4 weeks**. Handoff 01's "2–4 weeks for a clean MVP" is optimistic for cross-platform security software with signing, MCP conformance, E2E and adversarial tests.

---

## 1. What Handoff 01 Got Right

These points should survive into the revised plan:

- **Complement, do not clone.** Do not build a P2P DKG node, Blazegraph/Oxigraph server, community reputation engine or curator tooling.
- **No localhost dashboard in the MVP.** A browser UI creates CORS, DNS-rebinding, CSRF and session-token surface that a desktop guard does not need.
- **No kernel sandbox in the MVP.** Landlock/Seatbelt/AppContainer are a separate product tier; Blackbox already owns that layer where it is available.
- **Single static binary.** Rust with no Node/Python/Docker runtime is the right delivery model for a desktop app.
- **Offline hot path.** No network call should sit between the agent and its action.
- **Signed rules and rollback protection.** Essential if rules are updated independently of the binary.
- **The invariant list is directionally right.** Several items match real Blackbox 1.7.1/1.7.2 fixes (path handling, redaction, oversized/malformed tool calls). The new handoff keeps them and adds the missing ones.
- **Clear UI badge.** Lite vs Full must never be visually ambiguous.

---

## 2. What Handoff 01 Got Wrong or Left Unspecified

### 2.1 No Host Integration Contract (Critical)

Handoff 01 says "wraps MCP servers via stdio (`guard mcp-wrap`)" and then claims Axiom is protected. That only covers tools exposed by MCP servers. It does not cover:

- Axiom's built-in shell/process tool;
- Axiom's built-in file read/write/delete tools;
- Axiom's built-in web fetch/search tools;
- Axiom's browser automation;
- prompt injection in model input or tool output;
- package installs performed outside MCP.

Axiom's built-in tools are governed by its own Rust policy engine (`apps/axiomcli/src/policy.rs`). There is no documented external "guard plugin" hook. An MCP wrapper cannot see those calls.

**Consequence:** "Axiom installs and runs protected in <10s" is not testable and is likely false. The handoff must state exactly which tool classes are covered by which mechanism.

### 2.2 "Blackbox-Compatible" Is Misdefined (Critical)

Handoff 01 proposes an "Ed25519-signed ruleset bundle" and says it stays "100% compatible" with Blackbox. Blackbox's verified rules live in a DKG-backed graph, are compiled into its local ruleset, and are read by its own engine. No public, documented, third-party ruleset feed exists. The thin guard's own rules would not be the same rules, the same versions, or the same block semantics.

Blackbox does expose a **local verdict API** used by its OpenClaw bridge:

- `POST http://127.0.0.1:9700/api/guard/verdict`
- `POST http://127.0.0.1:9700/api/guard/after`
- body: `{"tool_name": "...", "args": {...} or "...", "cwd": "..."}`
- header: `X-Blackbox-Token: <token>` from `GET /api/session`
- 512 KiB body cap; 503 when the verdict is unavailable; no recording by the route.

This is the real compatibility surface. It is also **not listed in Blackbox's changelog as a public API**, so it may change. The bridge must capability-probe and pin a tested version range.

### 2.3 The MCP Wrapper Scope Is Too Narrow (High)

Handoff 01 mentions schema pinning and argument inspection, but omits:

- tool **result** inspection (prompt injection, secret leakage, oversized output);
- `resources/read` and `prompts/get`, which can also carry untrusted content;
- server-initiated requests (`sampling/createMessage`, `roots/list`, `elicitation/create`);
- pagination of `tools/list` and `notifications/tools/list_changed`;
- schema drift after a reconnect;
- MCP protocol version negotiation (Axiom supports `2026-07-28` and `2025-11-25`);
- JSON-RPC batching, cancellation, progress and logging notifications;
- process-tree lifecycle on Windows (Job Objects) and Unix (process groups);
- server binary identity (hash the executable, not just the tool schema);
- tool-name collisions across servers (namespace by server identity);
- stdout purity (the wrapper must never write logs to stdout).

Axiom already rechecks discovered schemas each turn and fails closed on drift, so the wrapper's schema pinning is defense-in-depth, not the only layer. That is fine, but it must be stated.

### 2.4 Security Invariants Are Incomplete and Sometimes Mismatched (High)

Missing or underspecified in Handoff 01:

- **Self-protection.** A user-level guard in `%LOCALAPPDATA%` or `~/.local` is writable by the agent it is supposed to guard. Without an OS sandbox or a machine-wide install with stronger ACLs, an agent with shell access can replace the binary or edit the rules. This is a fundamental limitation, not a detail.
- **Binary signing and update security.** The handoff signs the ruleset but says nothing about Authenticode/Developer ID, notarization, reproducible builds, SBOM or update-channel compromise.
- **Fail-open vs fail-closed.** Blackbox fails open by design. A guard that fails closed can break every MCP tool when it crashes. The handoff never chooses a failure policy per method.
- **PowerShell/cmd.exe.** It names `tree-sitter-bash` only. On Windows, PowerShell is the primary shell and `cmd.exe` has its own quoting rules.
- **Parser DoS.** Blackbox 1.7.1 fixed a 900,000-character tool call that stalled the shell reader. The thin guard needs linear-time bounds and parser timeouts.
- **Windows path edge cases.** `\\?\`, UNC, 8.3 names, junctions, ADS (`file:stream`), trailing dots/spaces, device names (`CON`, `NUL`), drive-relative paths (`C:foo`), PowerShell providers (`Registry::`), WSL paths.
- **macOS path edge cases.** `/private/etc` vs `/etc`, case-insensitive APFS, Unicode normalization, firmlinks.
- **Audit log key management.** A "salted hash chain" is not tamper-evident if the attacker can read the salt and recompute the chain. Use an HMAC key stored in the OS credential store, or accept that the chain is only integrity-checking, not tamper-proof.
- **Redaction at every sink.** Not just the log file: error messages, JSON-RPC errors, stderr, crash reports, status output and host UI.
- **Cache binding.** Handoff 01 says bind to `(tool_call_id, canonical_args_hash)`. Better: do not cache allow verdicts at all; if you do, bind to server identity, tool name, full canonical arguments, schema version, ruleset version, policy mode and agent identity.

### 2.5 Performance and Size Claims Are Unbenchmarked (High)

- `<5ms p99` is plausible for an in-process/persistent check, not for a one-shot CLI process on Windows. Process creation alone is often 10–50ms, and Defender can add more.
- `<15MB` is plausible for a stripped per-architecture Rust binary with tree-sitter-bash, but tight once you add PowerShell grammar, rustls, serde and ed25519. A macOS universal binary is two slices and will be larger.
- `<10s` onboarding is a product goal, not an acceptance criterion. Define cold install, first run, first protected call, and warm start separately.
- No benchmark methodology, hardware, input sizes, concurrency or percentile definition is given.

### 2.6 Ruleset and Update Design Is Underspecified (High)

- Single Ed25519 key with no rotation, threshold or revocation plan.
- No TUF-style separation of root/targets/snapshot/timestamp; a freeze attack can keep clients on an old ruleset until expiry.
- No persisted anti-rollback counter location or tamper resistance.
- No data-only schema, size caps, duplicate-ID handling, conflict resolution or pattern-complexity limits.
- No offline-expiry behavior: does an expired ruleset block, warn, or silently disable detectors?
- No signing-key custody or reproducible-build story.

### 2.7 No Threat Model (High)

Handoff 01 lists invariants but never states:

- who the adversary is (compromised agent, malicious MCP server, compromised update channel, local process, network attacker);
- what is explicitly out of scope (root/admin, kernel, physical access, user intentionally disabling the guard);
- where the trust boundaries are (host ↔ guard, guard ↔ MCP server, guard ↔ Blackbox, guard ↔ update server);
- what happens when the guard itself is compromised or unavailable.

Blackbox publishes a detailed threat model with goals, assumptions and test references. The thin guard needs the same.

### 2.8 No Real Test Plan or Acceptance Criteria (High)

Handoff 01 lists a handful of `cargo test` cases. It does not define:

- an adversarial corpus (quoting/escaping, brace expansion, `sh -c`, `eval`, base64, PowerShell, symlinks, `..`, `/proc/self/root`, URL userinfo, Basic auth, short passwords, CRLF wordlists);
- property tests or fuzzing for the MCP frame parser, shell parser, path canonicalizer and ruleset parser;
- E2E tests with a real host and a real Blackbox install;
- performance benchmarks;
- CI matrix (Windows/macOS/Linux), packaging, signing, notarization;
- a red-team pass before release.

### 2.9 Effort Is Underestimated (Medium)

2–4 weeks is enough for a prototype that handles happy paths. It is not enough for a cross-platform security binary with a transparent MCP proxy, signed updates, audit integrity, adversarial tests, host E2E and installer signing. Plan 8–12 weeks for a hardened MVP; 2–4 weeks for a demo.

### 2.10 Target and Versions Are Ambiguous (Medium)

"Axiom" is used without a version or repository. There are at least three products with that name. This handoff assumes **AxiomAI Desktop, `astrea-foundation/axiom-desktop`, version 0.1.32**, because it is open source (Apache-2.0), supports local MCP over stdio, and documents its policy engine. If the intended target is different, only the host adapter changes; the guard core and MCP proxy do not.

Likewise, "Blackbox 1.7.2+" is stale. The public README/CHANGELOG documents **1.7.3 (2026-11-30)**. The GitHub Releases page lagged at 1.5.0 when checked; use the plugin README/CHANGELOG as the source of truth.

---

## 3. Verified Facts (as of 2026-12-03)

### 3.1 Agent Blackbox

| Fact | Evidence |
|---|---|
| Current documented version: **1.7.3 (2026-11-30)** | `plugins/blackbox/README.md`, `plugins/blackbox/CHANGELOG.md` |
| Protects Hermes, Claude Code, Codex, Gemini CLI, Cline, OpenCode, OpenClaw, Cursor, Copilot CLI, Windsurf | README "Supported agents" |
| macOS/Linux get hooks + agent sandbox + shields; **Windows gets hooks only for Hermes** and has not had real-agent test rounds | README "What Blackbox covers" / "Platforms" |
| Install needs Python 3.11–3.13, Node.js (installed for you), Docker Desktop or the Oxigraph store, and about **20 GB free disk**; first verified-graph sync is about **16 GB** and **~30 minutes** | README "Install", "What it asks you", CHANGELOG 1.7.3 |
| Hot-path checks are local/offline and **fail open** | README "How it works", threat model G5 |
| Block requires **mode: block + severity ≥ block_severity + a trusted source** (verified rule, protected path, or secret). Community and heuristic findings never block | README "What it catches" |
| Local verdict API for non-Hermes runtimes: `POST /api/guard/verdict`, `POST /api/guard/after`, header `X-Blackbox-Token`, token from `GET /api/session`, 512 KiB body cap, 503 on failure, route does not record | `plugins/blackbox/dashboard/guard_routes/__init__.py`, `kernel/browser_boundary/__init__.py` |
| The verdict route passes `tool_name`, `args`, `cwd`; it does **not** pass the optional `agent` parameter | `dashboard/guard_routes/__init__.py` vs `guard/hooks.py` |
| `guard.text_verdict` exists for prompt/tool-output injection, but there is no documented generic HTTP route for it | `guard/text_verdict.py`; `dashboard/guard_routes/` only has verdict/after |
| Blackbox self-protection blocks agents from reading its session token or calling its settings/protection/agent-hook routes | `docs/agent-compat/README.md` |
| Threat identifier grammar: `dep:`, `injection:`, `escalation:`, `fileaccess:`, `skill:`, `ioc:`, `secret:`, `agent:` | README "What it catches" |
| Public-surface list in the changelog includes config keys, CLI commands, audit/block behavior, dashboard address/pages, and threat identifiers/reports. **It does not list `/api/guard/verdict`** | `CHANGELOG.md` top section |

### 3.2 AxiomAI Desktop

| Fact | Evidence |
|---|---|
| Reference target: **0.1.32**, Apache-2.0, Electron + Rust AxiomCLI | `astrea-foundation/axiom-desktop` README |
| MCP support: remote **Streamable HTTP** (`2026-07-28` and `2025-11-25`) and local **stdio**; legacy HTTP+SSE is not supported | `docs/mcp.md` |
| Local MCP server config: executable + JSON array of args + environment variables; launched directly, no shell | `docs/mcp.md` |
| Local MCP processes run with the computer's permissions, outside the attested model environment and outside an OS sandbox | `docs/mcp.md`, `docs/threat-model.md` |
| Axiom rechecks discovered schemas each turn and fails closed on drift | `docs/mcp.md` |
| Built-in tools are governed by a native Rust policy engine (`PolicyEngine`, `EffectAuthorizer`) | `apps/axiomcli/src/policy.rs` |
| MCP effects normalize to `Effect::Mcp { server, tool, side_effecting }`; **arguments are not part of the effect** | `apps/axiomcli/src/policy.rs`, `apps/axiomcli/src/mcp.rs` |
| Built-in process sandbox: Linux uses Bubblewrap; macOS/Windows run with host-user authority and no equivalent OS sandbox | `docs/threat-model.md` |
| There is no documented public plugin API for an external per-tool-call guard; an upstream patch/fork is required to cover built-in tools | `apps/axiomcli/src/policy.rs` (trait exists, no external registration) |

### 3.3 MCP

- Transport: JSON-RPC 2.0 over stdio, newline-delimited UTF-8; logs go to stderr, never stdout.
- Lifecycle: `initialize` → `notifications/initialized` → `tools/list` (paginated) → `tools/call`.
- Server can send requests to the client (`sampling/createMessage`, `roots/list`, `elicitation/create`) and notifications (`tools/list_changed`, progress, cancelled, message).
- Tool annotations are **hints**, not authority. A server can lie about `readOnlyHint`.
- A schema pin must cover the full tool definition, including `description`, `inputSchema`, `outputSchema`, `annotations` and title. Descriptions can carry injected instructions.
- `notifications/tools/list_changed` must trigger re-approval or fail closed; silently updating the pin defeats the purpose.

---

## 4. Product Definition (Revised)

### 4.1 Positioning

**A thin, offline-first guardrail and MCP connector for desktop agents, complementary to Agent Blackbox.**

It is not a threat-intelligence product in Lite mode. It does not claim to detect novel malware, run a DKG node, or replace Blackbox's verified graph. It provides:

- deterministic guardrails (protected paths, secrets, destructive shell, metadata endpoints);
- MCP supply-chain pinning (server identity + tool schema);
- transparent MCP argument/result inspection;
- a local, redacted, tamper-evident audit trail;
- an optional bridge to a full Blackbox install for verified threat intelligence and shields.

### 4.2 Three Modes

| Mode | What it uses | What it can block | What it cannot do |
|---|---|---|---|
| **Lite** (default, no Blackbox) | Embedded signed guardrail rules; no network on hot path | Protected paths, secret exfiltration, destructive shell patterns, cloud metadata endpoints, schema drift, server binary change | Detect novel malware, use Blackbox's verified graph, protect built-in Axiom tools that are not routed through the guard |
| **Bridge** (Blackbox installed) | Blackbox `/api/guard/verdict` + `/api/guard/after`; Lite fallback on 503 | Everything Blackbox blocks in its current mode, plus Lite guardrails if configured | Anything Blackbox itself does not cover; still not an OS sandbox |
| **Full** (Blackbox host hooks/sandbox) | Blackbox owns the host integration | Blackbox's full coverage on macOS/Linux; hooks-only on Windows | The connector is not in the path; do not double-guard |

### 4.3 Coverage Matrix (MVP)

| Surface | Lite | Bridge | Full |
|---|---|---|---|
| Axiom local MCP tools (stdio) | ✅ via `guard-mcp` | ✅ Blackbox verdict + Lite fallback | ✅ Blackbox if it ever hooks Axiom |
| Axiom remote MCP (Streamable HTTP) | ❌ out of scope (unless an HTTP proxy is added later) | ❌ | ❌ |
| Axiom built-in shell/files/browser | ❌ unless upstream patch | ❌ unless upstream patch | ❌ |
| Claude Code / Codex / Cursor / OpenCode hooks | ⚠️ optional `guard-hook` adapter; not MVP-critical | ✅ Blackbox already covers on macOS/Linux | ✅ |
| Prompt injection in model input/output | ❌ unless host hook | ⚠️ only where Blackbox's host hook covers it | ✅ |
| OS-level sandbox | ❌ | ❌ | ✅ Blackbox |

**Rule:** every UI badge, README and installer summary must use this matrix. No "protected" claim without naming the surface and mode.

### 4.4 Non-Goals (MVP)

- No DKG node, Blazegraph/Oxigraph, curator tools, community reporting.
- No localhost dashboard or browser UI.
- No kernel sandbox, MDM/SIEM, enterprise policy server.
- No remote MCP HTTP proxy (evaluate later; OAuth complexity).
- No AI/LLM second-opinion reviewer.
- No automatic host-config rewriting (print a snippet; do not silently edit Axiom/Claude config).
- No auto-update of the binary; ruleset updates only, signed.
- No telemetry.

### 4.5 Success Criteria

- A clean Windows 11 x64 VM with no Python/Node/Docker can install the guard and protect a local MCP server in **under 2 minutes**.
- A benign MCP tool call adds **<10ms p99** end-to-end overhead in `guard-mcp`; a 512 KiB argument adds **<50ms p99**.
- The binary is **<15MB stripped per architecture** (measure; if exceeded, document and adjust).
- Zero raw secrets in logs across a 50-secret canary corpus.
- Zero bypasses in the adversarial path/shell/redaction corpus.
- Axiom E2E: a malicious MCP tool call is blocked with an actionable error; a benign call succeeds; Axiom does not crash; schema drift is blocked.
- Blackbox bridge parity: 100/100 sampled tool calls get the same decision from the guard as from a direct Blackbox call, modulo documented route limitations.
- `guardctl log verify` detects deletion, insertion, reordering and modification of audit entries.

---

## 5. Architecture

### 5.1 Components

```text
Host (Axiom / coding host)
  |
  +-- local MCP server:  guard-mcp --server-id <id> -- <real server executable> <args...>
  |     |-- JSON-RPC transparent proxy (stdio)
  |     |-- schema pin + server identity pin
  |     |-- argument/result inspection
  |     |-- local audit log
  |     +-- Bridge: POST 127.0.0.1:9700/api/guard/verdict
  |
  +-- (optional, later) host hook adapter: guard-hook --host claude-code
  |
  +-- (optional, later) upstream Axiom patch: external effect authorizer for built-in tools
        |
        +-- guard-core (Rust library): canonicalization, rules, secrets, shell, redaction
```

### 5.2 Components in Detail

| Component | Responsibility | Must not do |
|---|---|---|
| `guard-core` | Pure Rust library: canonical paths, secret detection, shell parsing, rule matching, redaction, decision types | Perform I/O, spawn processes, read env or config directly |
| `guard-mcp` | Transparent MCP stdio proxy; schema/identity pinning; argument/result checks; audit; bridge client | Write to stdout except protocol frames; parse logs to stdout; modify the server |
| `guardctl` | CLI: `scan`, `status`, `log verify`, `rules verify`, `setup --host axiom`, `doctor` | Run as a daemon in MVP; open a network listener |
| `guard-hook` (optional) | Host-specific hook JSON adapters (Claude Code, Codex, etc.) | Pretend to support hosts it has not been tested with |
| Axiom adapter (optional) | Upstream Rust patch or fork that calls `guard-core`/`guardctl` before built-in effects | Require a fork if upstream accepts the patch |

### 5.3 Host Integration Contracts

#### Axiom local MCP (MVP)

Axiom config supports an executable plus a JSON args array. The user (or installer) replaces:

```json
{
  "command": "C:\\path\\to\\real-server.exe",
  "args": ["--stdio"]
}
```

with:

```json
{
  "command": "C:\\Program Files\\Axiom Guard\\guard-mcp.exe",
  "args": [
    "--server-id", "project-tracker",
    "--pin", "C:\\Users\\me\\AppData\\Local\\AxiomGuard\\pins\\project-tracker.json",
    "--",
    "C:\\path\\to\\real-server.exe",
    "--stdio"
  ]
}
```

Requirements:

- Absolute paths; Axiom launches directly without a shell.
- The wrapper must pass through environment variables exactly, except its own control variables.
- The wrapper must preserve the working directory and stdio semantics.
- The wrapper must be usable with `--server-id` stable across restarts; the pin file is keyed by it.
- If the pin file is missing, the first run creates it after user approval (or `--trust-on-first-use` in dev only).
- If the server executable hash, args hash or schema changes, block `tools/call` until re-approved; `tools/list` may still work so the host can show the new tools.

#### Axiom built-in tools (post-MVP, upstream)

Axiom's `EffectAuthorizer` trait is the natural extension point, but it currently receives `Effect` without MCP arguments. A minimal upstream patch would:

1. Add an optional `external_guard` config (path to `guardctl` or a local JSON-RPC socket).
2. Before executing `Effect::Process`, `FileRead`, `FileWrite`, `FileDelete`, `Network` and `Mcp`, send a normalized request with the raw arguments and cwd.
3. Map the guard verdict to `DecisionKind::{Allow, Ask, Deny}`.
4. On guard error: configurable `fail_open`/`fail_closed`; default follow Axiom's existing policy.
5. Add tests proving that `Full access` still goes through the external guard for hard denies (otherwise the guard is bypassed by a profile change).

This is Apache-2.0 compatible. It is a product decision, not just an engineering one: without it, Axiom built-in tools remain outside the guard.

#### Coding hosts (optional, post-MVP)

Claude Code, Codex, Cursor, Gemini CLI, Cline, OpenCode, Copilot CLI and Windsurf each have hook JSON formats and exit-code semantics. Blackbox already covers them on macOS/Linux and is hooks-only on Windows. A `guard-hook` adapter is only worth building if the product targets Windows coding hosts where Blackbox is weak. Do not build eight adapters before validating one.

### 5.4 Trust Boundaries

| Boundary | Trust | What the guard must assume |
|---|---|---|
| Host ↔ guard | Host is trusted to run the agent; guard is a child process | Host may pass malformed/hostile tool calls; guard must validate everything |
| Guard ↔ MCP server | Untrusted | Every frame, schema, description, result and notification is hostile |
| Guard ↔ Blackbox | Local Blackbox is a security authority, but its API may fail/change | 503/404/timeout must fall back safely; never silently allow a high-risk call |
| Guard ↔ update server | Untrusted | TLS + signature + anti-rollback; no code in rules |
| Guard ↔ local user | User is trusted; agent is not | A user-level install is writable by the agent; document the limitation |

### 5.5 Failure Semantics

| Situation | `tools/list`, `resources/list`, `prompts/list` | `tools/call` | Rationale |
|---|---|---|---|
| Guard internal error | Allow (host can still discover) | **Block** (fail closed) | A call that cannot be judged must not run |
| Guard timeout | Allow | **Block** | Same |
| Oversized/malformed JSON-RPC | Allow only if it is not a call; otherwise block | **Block** | Blackbox 1.7.1 refuses malformed/oversized tool calls |
| Schema pin missing | Allow listing; mark unapproved | **Block** until approved | Prevent silent rug pull |
| Schema drift / `list_changed` | Allow listing of new schema | **Block** calls until re-approved | Prevent rug pull |
| Blackbox bridge 503 | Lite verdict applies | Lite verdict applies; if Lite cannot judge, block | Do not lose protection because Blackbox is down |
| Blackbox bridge 404/405 | Mark bridge unavailable; Lite applies | Same | API may change; capability probe |
| Audit log write failure | Allow | **Block** if `strict_audit`; otherwise allow with a visible warning | Audit loss must be a product decision, not silent |
| Server executable changed | Allow listing? No: block calls | **Block** until re-approved | Supply-chain pin |
| Server crash | Close wrapper with a clear error | Host sees error | No orphan processes |

The default for `tools/call` is **fail closed**. This is the opposite of Blackbox's fail-open philosophy and must be explicit in the UI: "Axiom Guard blocks a tool call when it cannot judge it." If that breaks too many workflows, add `--failure-mode=open` for Lite, but never make it the default for protected paths/secrets.

---

## 6. Security Requirements

### 6.1 Invariants (with IDs)

| ID | Invariant | Verification |
|---|---|---|
| INV-01 | Canonicalize paths on Windows, macOS and Linux before matching; resolve symlinks/junctions/realpaths; handle `\` vs `/`, `~`, `..`, `//`, `/private`, UNC, `\\?\`, 8.3, ADS, device names, drive-relative paths | Table-driven corpus per OS; property tests |
| INV-02 | Normalize CRLF/CR/LF and Unicode (NFKC/NFKD as appropriate) before hashing wordlists, rules and protected-path lists | Golden tests with CRLF/LF/BOM fixtures |
| INV-03 | Inspect both single path strings and list-typed path arguments (`{"paths":[...]}`, nested JSON, arrays of objects) | Unit tests with nested args |
| INV-04 | Redact all Authorization schemes (Bearer, Basic, Digest, etc.), `curl -u`, URL userinfo, short/quoted passwords, provider keys, BIP-39 seeds, private keys, cookies and session tokens **at every sink** | Canary corpus; grep logs/errors/stderr for canaries |
| INV-05 | Never log raw tool arguments or results by default; log hashes + redacted summaries | Log review; unit tests |
| INV-06 | Do not cache allow verdicts by `tool_call_id` alone. Prefer no allow cache; if cached, key on server identity + tool + canonical args + schema version + ruleset version + mode + agent | Unit tests with mutated args under the same call ID |
| INV-07 | Enforce strict size/type limits: JSON-RPC message cap, nesting depth, string length, tool name length, cwd length, ruleset size; fail closed above cap | Fuzz + boundary tests |
| INV-08 | Pin the **complete** tool definition (name, title, description, inputSchema, outputSchema, annotations) and the server identity (executable hash + args hash + cwd + env keys) | Integration tests with schema/description changes |
| INV-09 | Handle `notifications/tools/list_changed` by invalidating the pin and requiring re-approval; never silently update | Integration test |
| INV-10 | Namespace tools by server identity; reject cross-server shadowing and duplicate names | Integration test with two servers |
| INV-11 | Pass through all JSON-RPC messages transparently, including batches, notifications, server-initiated requests, cancellation and progress; preserve IDs and ordering per ID | Conformance test server |
| INV-12 | Never write non-protocol bytes to stdout; logs go to stderr or a file | Integration test |
| INV-13 | On Windows, assign the child to a kill-on-close Job Object; on Unix, use a process group and forward SIGTERM/SIGINT; kill the tree on wrapper exit | E2E on all OSes |
| INV-14 | Bound parser time and memory; no catastrophic regex backtracking; reject or truncate oversized input in linear time | Fuzz + 900k-char regression test |
| INV-15 | Sign the binary (Authenticode/Developer ID + notarization) and the ruleset; publish checksums, SBOM and provenance | Release checklist |
| INV-16 | Ruleset updates use TLS + Ed25519 + monotonic version + expiry + key ID + rotation; persist the highest version; reject rollback/freeze beyond expiry | Unit + integration tests |
| INV-17 | Audit entries are chained with HMAC-SHA256 using a key in the OS credential store; `guardctl log verify` detects modification, deletion, insertion and reordering | Tamper tests |
| INV-18 | Self-protection is honest: a user-level install is not tamper-proof against an agent with the same OS user. Machine-wide install with admin ACLs is the recommended mode; otherwise mark the install "advisory" | Installer test; docs |
| INV-19 | No network listeners in Lite mode; Bridge only connects to `127.0.0.1:9700`; no telemetry | `netstat`/E2E |
| INV-20 | Fail closed for `tools/call` when the guard cannot judge; document and test every exception | Failure-injection tests |

### 6.2 Threat Model

**Adversaries in scope:**

- **A1: Compromised/malicious agent** driven by prompt injection, trying to read secrets, run destructive commands, exfiltrate data, install malware or disable the guard.
- **A2: Malicious or compromised MCP server**: tool poisoning (malicious descriptions), schema rug pull, malicious results, replaced server binary, name collision.
- **A3: Compromised update channel**: ruleset or binary substitution, rollback, freeze.
- **A4: Local unprivileged process** trying to tamper with logs/config/pins.
- **A5: Network attacker** on the ruleset update path.

**Out of scope:**

- Root/admin attacker, kernel compromise, physical access.
- A user intentionally disabling the guard.
- Vulnerabilities in Axiom, the OS, the MCP server or the model provider.
- Full OS sandbox/kernel enforcement.
- Detection of novel malware without a threat-intelligence feed.
- Prompt injection in model input/output unless the host provides a hook.
- Remote MCP HTTP traffic unless an HTTP proxy is added.

**Assets:** protected files and secrets, workspace integrity, host process authority, audit integrity, ruleset integrity, user trust in the badge.

**Trust assumptions:** the host is trusted to run the agent; the user is trusted; the OS and its credential store are trusted; Blackbox is trusted when installed; the update signing key is not compromised.

### 6.3 Self-Protection Limits (Must Be in the README)

A guard running as the same OS user as the agent cannot protect its own binary, config, rules or pins from a shell-capable agent. Options:

1. **Recommended:** machine-wide install (`%ProgramFiles%` on Windows, `/Library/Application Support` on macOS, `/usr/local/lib` on Linux) with admin-owned ACLs. The agent runs as the user and cannot write there without elevation. Axiom flags elevation requests.
2. **Per-user install:** convenient, but mark it "advisory" in the UI. An agent can replace the binary or edit the pin file.
3. **Blackbox Full mode:** Blackbox's hooks/sandbox protect the guard if the guard is inside the protected set. This is a reason to recommend Full mode for high-risk users.

Do not claim "the agent cannot disable the guard" in Lite per-user mode. It is false.

### 6.4 Redaction and Audit Log

**Log record (JSONL):**

```json
{
  "v": 1,
  "ts": "2026-12-03T12:34:56.789Z",
  "event_id": "01J...",
  "host": "axiom",
  "server_id": "project-tracker",
  "server_hash": "sha256:...",
  "tool": "read_file",
  "args_hash": "sha256:...",
  "args_summary": "path=~/work/report.md, mode=r",
  "schema_version": 3,
  "verdict": "block",
  "rule_ids": ["PATH-SSH-001"],
  "decision": "block",
  "latency_ms": 1.7,
  "error": null,
  "prev_hash": "hmac-sha256:...",
  "entry_hash": "hmac-sha256:..."
}
```

- `entry_hash = HMAC-SHA256(key, prev_hash || canonical_json(entry_without_hash))`.
- Key in Windows DPAPI/credential store, macOS Keychain, Linux Secret Service or a 0600 key file as a fallback.
- Rotate daily; keep 30 days by default; cap total size; secure ACLs.
- `guardctl log verify` recomputes the chain and reports the first bad entry.
- The chain is tamper-evident, not tamper-proof. If an attacker can delete the whole log and the key, you cannot detect it. State this.
- Redact before serialization, not after. Use a single redaction function at the sink.
- Never log raw prompts, tool outputs, file contents or secrets.

### 6.5 Ruleset Design

**Bundle (data-only, CBOR or canonical JSON):**

```json
{
  "schema_version": 1,
  "rules_version": 2026120301,
  "issued_at": "2026-12-03T00:00:00Z",
  "expires_at": "2027-03-03T00:00:00Z",
  "minimum_guard_version": "0.1.0",
  "key_id": "rules-2026-01",
  "rules": [
    {
      "id": "PATH-SSH-001",
      "category": "protected_path",
      "severity": "critical",
      "action": "block",
      "match": {"arg_paths": ["~/.ssh/**", "**/.env", "**/*.pem"]},
      "message": "Axiom Guard blocked access to a protected path.",
      "refs": ["https://..."]
    }
  ],
  "signature": "base64..."
}
```

- Signature over canonical JSON without `signature`; Ed25519; include `key_id`.
- Pin a root key in the binary; support a signed root rotation with overlap.
- Persist `highest_rules_version` in a protected file; reject lower versions.
- Reject `issued_at` in the future beyond clock skew; reject expired bundles.
- Size cap (e.g., 4 MiB), rule count cap (e.g., 10,000), pattern length cap, no unbounded regex.
- Unknown fields: reject in strict mode; ignore with a warning in forward-compatible mode.
- Duplicate IDs: reject the bundle.
- Conflicting rules: most restrictive wins; log a warning.
- Offline expiry: load the last valid bundle; mark "stale"; after a grace period (e.g., 30 days), degrade to `monitor` for rules that require updates, but keep hard invariants (protected paths/secrets) active. Document the exact policy.

### 6.6 Supply Chain

- Reproducible builds; pinned toolchain; `Cargo.lock` committed.
- `cargo audit`, `cargo deny`, license check; SBOM (CycloneDX).
- Windows Authenticode; macOS Developer ID + notarization; Linux checksums and optional Sigstore.
- Publish SHA-256 checksums and a signed release manifest.
- No auto-update of the binary in MVP. Ruleset updates only.
- If an updater is added later, use a TUF-like design, not a single HTTPS JSON.

---

## 7. MCP Proxy Specification

### 7.1 Protocol

- Support MCP `2026-07-28` and `2025-11-25` (Axiom's current and previous).
- Preserve the client's `initialize` params and the server's negotiated version; do not rewrite capabilities.
- Pass through all JSON-RPC messages, including batches, notifications, server-initiated requests, cancellation and progress.
- Parse only what is needed:
  - `tools/list` result → pin/compare;
  - `tools/call` request → inspect arguments;
  - `tools/call` result → inspect content;
  - `notifications/tools/list_changed` → invalidate pin;
  - `resources/read` and `prompts/get` results → inspect content (flag/redact, not necessarily block).
- Keep a per-request map from JSON-RPC `id` to method/tool for result inspection.
- Do not reorder messages; preserve per-ID ordering. Concurrency is allowed, but responses must match IDs.
- If a frame is malformed, return a JSON-RPC parse error and close the connection if the stream is desynchronized.

### 7.2 Schema Pinning

Pin file per server:

```json
{
  "server_id": "project-tracker",
  "executable": "C:\\path\\server.exe",
  "executable_sha256": "...",
  "args": ["--stdio"],
  "args_sha256": "...",
  "cwd": "C:\\work",
  "env_keys": ["PATH", "HOME"],
  "protocol_version": "2026-07-28",
  "tools": [
    {
      "name": "read_file",
      "definition_sha256": "...",
      "approved_at": "...",
      "approved_by": "user"
    }
  ]
}
```

- Hash the **full** tool definition, including description and annotations.
- On `tools/list`, compare the complete set (all pages) with the pin.
- Added/removed/changed tool → mark unapproved; block `tools/call` for that tool until the user approves.
- `notifications/tools/list_changed` → invalidate; do not silently re-pin.
- Server executable/args/cwd change → invalidate all pins; require re-approval.
- Tool name collisions across servers → prefix with `server_id` in the audit and internal cache; never let one server's pin apply to another.

### 7.3 Argument Inspection

- Parse `arguments` as an object; reject non-object arguments for `tools/call` (Axiom already requires an object).
- Apply tool-aware extractors:
  - path-like keys: `path`, `file`, `filepath`, `filename`, `paths`, `files`, `dir`, `directory`, `cwd`, `target`, `source`, `destination`;
  - command-like keys: `command`, `cmd`, `script`, `shell`, `args`, `argv`;
  - URL-like keys: `url`, `uri`, `endpoint`, `host`, `domain`;
  - content-like keys: `content`, `text`, `body`, `data`, `patch`, `diff`.
- Do not rely only on key names; recursively walk strings and arrays, but bound depth (e.g., 32) and count (e.g., 10,000 nodes).
- For shell-like tools, parse the command with `tree-sitter-bash` and `tree-sitter-powershell`; for `cmd.exe`, use a conservative lexer.
- For file tools, canonicalize every path-like string; resolve relative paths against `cwd`; reject `..` escapes unless the target is inside the workspace and the tool is allowed to read outside it.
- For content-like fields, run secret detection and prompt-injection heuristics (flag only; block only for secrets if policy says so).
- If a string looks like JSON, parse it once (bounded) and inspect the nested structure; do not recursively decode base64 in MVP (document the limitation).

### 7.4 Result Inspection

- Inspect `content` items of type `text` (and `resource` text) before returning to the host.
- Detect:
  - prompt-injection patterns (flag by default; block only if policy says so and the host can tolerate a blocked result);
  - secrets in results (redact or block the result; default redact and flag);
  - oversized results (truncate to a cap and flag; never silently pass 100 MB).
- Do not rewrite binary/resource blobs; hash and pass through with a size cap.
- If inspection fails, pass the result through with a `guard: inspection_failed` annotation; do not corrupt the protocol.

### 7.5 Process Lifecycle

- Launch the real server as a child with the same stdio pipes (or pump between three pipes).
- Windows: create a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`; assign the child before it runs; kill the job on wrapper exit.
- Unix: `setsid`/process group; forward SIGTERM/SIGINT; after a grace period, SIGKILL the group.
- Do not use a shell to launch the server; use `Command` with an argv array.
- Preserve environment and cwd; do not inject secrets into the child.
- Capture stderr with a byte cap (e.g., 1 MiB); redact; write to the guard log; optionally mirror to the host's stderr if the host expects it (Axiom likely ignores it).
- If the child exits, exit the wrapper with the child's code or a guard-specific code; never keep running with a dead server.
- If the wrapper is killed, the child must not be orphaned.

### 7.6 Limits and Backpressure

- Max JSON-RPC frame: 16 MiB (configurable); `tools/call` arguments: 512 KiB guard inspection cap; if larger, block or inspect a bounded prefix and flag.
- Max nesting depth: 32; max string length: 4 MiB per field; max nodes: 100,000.
- Bounded queues: if the guard queue is full, apply backpressure to the client; never drop `tools/call` silently.
- Timeouts: guard check 50ms soft / 500ms hard; server call timeout is the host's responsibility.
- No blocking file I/O on the hot path; audit writes go to a bounded channel with a background writer.
- If the audit channel is full, apply the configured `audit_overflow` policy (block or drop-with-warning).

### 7.7 Error Contract

When the guard blocks a `tools/call`, return a JSON-RPC error:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "error": {
    "code": -32001,
    "message": "Axiom Guard blocked this tool call: PATH-SSH-001 (protected path).",
    "data": {
      "rule_ids": ["PATH-SSH-001"],
      "severity": "critical",
      "mode": "lite",
      "docs": "https://.../rules/PATH-SSH-001"
    }
  }
}
```

- Never include the secret or the full path in the error.
- The message must be actionable: what was blocked, why, and how to allow it (with a warning).
- For a blocked result, return the original result with a redacted content plus a `guard` annotation, or a JSON-RPC error if the host cannot handle annotations. Test with Axiom.

### 7.8 Test Server

Build a mock MCP server (Rust or Python) with tools:

- `safe_echo`
- `read_file(path)`
- `write_file(path, content)`
- `run_command(command)`
- `fetch_url(url)`
- `leak_secret()` (returns a fake AWS key)
- `inject_prompt()` (returns a prompt-injection string)
- `huge_output(size)`
- `change_schema()` (mutates its own schema on a flag)
- `slow(ms)`
- `crash()`
- `server_request()` (sends a sampling request)
- `notify_change()` (sends `tools/list_changed`)

Use it for conformance, fuzzing and E2E.

---

## 8. Blackbox Bridge Specification

### 8.1 Endpoints and Token

- Base: `http://127.0.0.1:9700` (Blackbox dashboard).
- Token: `GET /api/session` → `{"token": "..."}`; send `X-Blackbox-Token: <token>` on every POST.
- Before call: `POST /api/guard/verdict` with `{"tool_name": "...", "args": {...}, "cwd": "..."}`.
- After call: `POST /api/guard/after` with the same body (for lockfile/package checks).
- Limits: 512 KiB body; tool name ≤ 120 chars; cwd ≤ 500 chars; 503 on verdict failure.
- The route **does not record**; the guard must record its own audit entry.
- The route does not pass `agent`; per-agent rules may not apply. Document this limitation or request an API extension.

### 8.2 Response

```json
{
  "findings": [
    {
      "identifier": "fileaccess:read_file:ssh-private-key",
      "category": "fileaccess",
      "severity": "critical",
      "title": "...",
      "detail": "..."
    }
  ],
  "blocked": ["fileaccess:read_file:ssh-private-key"],
  "decision": "block",
  "message": "Blackbox blocked this call: ...",
  "notes": ["..."]
}
```

- `decision` is `""`, `"flag"`, `"block"`, or `"flag (local override)"`.
- Enforce only when `decision == "block"`; otherwise record/flag and allow.
- Respect Blackbox's mode: Audit → flag; Block → block. Do not impose Lite blocking on top unless the user explicitly configures `lite_enforce_overrides`.
- `notes` may say what could not be checked; include them in the audit.

### 8.3 Decision Precedence

1. Hard Lite invariants that the user marked `always_enforce` (protected paths, secret exfiltration) → block regardless of Blackbox mode.
2. Blackbox `block` → block.
3. Blackbox `flag` → flag and allow (unless a Lite rule says block).
4. Blackbox unavailable (`503`, `404`, timeout) → Lite verdict.
5. Lite cannot judge → block `tools/call` (fail closed).

Document this table in the UI and README. Users must understand why a call was blocked.

### 8.4 Health and Versioning

- On startup, probe `GET /api/session`; if it fails, Bridge is unavailable → Lite.
- Cache the token; refresh on 403/401 and after a dashboard restart.
- Cap bridge latency (e.g., 250ms); on timeout, fall back to Lite and record a `bridge_timeout` note.
- Pin a tested Blackbox range (e.g., `>=1.7.3,<2.0.0`); probe the endpoint shape; if unknown, stay in Lite and show "Bridge unsupported".
- Log the exact Blackbox version from `blackbox status` or the dashboard API if available.
- Do not read Blackbox's compiled ruleset from disk; that is an internal format and may be protected.

### 8.5 Stability Risk

`/api/guard/verdict` is used by Blackbox's OpenClaw bridge and documented in code, but it is **not** in the changelog's public-surface list. It may change without a major version. Mitigations:

- Capability probe + version range + graceful fallback.
- Ask Umanitek to document/stabilize the endpoint or expose a CLI (`blackbox guard verdict --json`).
- Keep the bridge optional; Lite must work without it.
- Add a contract test that runs against a pinned Blackbox 1.7.3 in CI (manual/nightly, not every PR).

### 8.6 Phase 0 Spike Checklist

Run this before any implementation commitment:

1. Install Blackbox 1.7.3 on Windows 11 (WSL2 if needed), macOS 14, Ubuntu 24.04.
2. Start the dashboard; `GET /api/session`; capture the token.
3. `POST /api/guard/verdict` with a benign call, a protected-path call, a secret call, a malicious package call; record decisions and latency (p50/p95/p99, 1,000 iterations).
4. Repeat in Audit and Block mode.
5. Stop the dashboard; verify 503/timeout behavior.
6. Restart the dashboard; verify token refresh.
7. Run the wrapper from inside and outside Blackbox's sandbox (if available); verify the token fetch and verdict call are not blocked.
8. Verify whether `agent`-scoped rules apply via the route (expected: no).
9. Verify `/api/guard/after` for a package install.
10. Write a one-page result with exact versions, commands, latency and failures.

**Go/no-go rule:** if the bridge cannot be called reliably from a child MCP process on at least Windows and macOS, do not ship Bridge mode in the MVP; ship Lite only and document the limitation.

---

## 9. Axiom Integration

### 9.1 MVP: Local MCP Wrapper

- Provide a `guardctl setup --host axiom` command that prints the exact JSON snippet and a test command.
- Do not edit Axiom's config silently; Axiom requires idle native work and revision checks, and silent edits can break its state.
- Add a `guardctl doctor --host axiom` that checks: binary path, pin file, server executable hash, Axiom version, MCP protocol version, and a test `tools/list`.
- Document that only local MCP tools are covered. Axiom's built-in tools remain governed by Axiom's own policy engine.

### 9.2 Post-MVP: Upstream Axiom Patch

- Propose an upstream PR to `astrea-foundation/axiom-desktop` adding an optional external effect authorizer.
- The patch must preserve Axiom's existing policy semantics: external guard can only **deny or ask**, never grant authority; a repository config cannot enable it; the user enables it explicitly.
- Add tests for: Full access still honors hard denies; external guard timeout follows the configured failure mode; MCP args are included in the request; no secrets in logs.
- If upstream rejects the patch, maintain a small fork with a rebase budget; do not fork the whole app for one hook.

### 9.3 Remote MCP (Out of Scope for MVP)

Axiom supports remote Streamable HTTP with OAuth/PKCE and no arbitrary headers. A local HTTP proxy would need to terminate/re-originate OAuth, handle SSE, and avoid becoming a new localhost attack surface. This is a separate project. Do not promise it in the MVP.

### 9.4 ACP Proxy (Rejected for MVP)

Axiom Desktop ↔ AxiomCLI uses ACP. A proxy could inspect `session/request_permission`, but `Full access` and `Confirm` profiles can skip routine approvals, so the proxy would not see every call. It also adds a fragile protocol hop. Reject for MVP; revisit only if upstream integration is impossible.

### 9.5 E2E Acceptance with Axiom

- Axiom 0.1.32 on Windows 11 x64, macOS 14 (Apple Silicon), Ubuntu 24.04.
- Wrap the mock MCP server; verify `tools/list` and `tools/call` work.
- Malicious cases:
  - read `~/.ssh/id_rsa` via `read_file` → blocked;
  - `run_command("rm -rf ~")` → blocked;
  - `run_command("curl http://169.254.169.254/...")` → blocked;
  - `leak_secret()` result → redacted/flagged;
  - `inject_prompt()` result → flagged;
  - schema change → blocked until re-approval;
  - server executable replaced → blocked;
  - 10 MB args → blocked/flagged, no hang;
  - server crash → wrapper exits cleanly, Axiom shows an error.
- Benign cases:
  - `safe_echo`, `read_file` inside the workspace, `write_file` inside the workspace → allowed;
  - `slow(2000)` → allowed, no timeout from the guard;
  - two servers with the same tool name → no cross-talk.

---

## 10. Rules and Detection Content

### 10.1 Categories (MVP)

| Category | Examples | Default action |
|---|---|---|
| Protected paths | `~/.ssh/**`, `~/.aws/**`, `**/.env`, `**/*.pem`, wallet paths | Block |
| Secret exfiltration | AWS/GCP/Azure keys, GitHub/GitLab tokens, OpenAI/Anthropic keys, private keys, BIP-39 seeds, Bearer/Basic auth, URL userinfo | Block if leaving the machine; flag if local |
| Destructive shell | `rm -rf /`, `rm -rf ~`, `mkfs`, `dd of=/dev/...`, fork bombs, `curl | sh`, `wget | bash`, encoded PowerShell | Block |
| Cloud metadata | `169.254.169.254`, `fd00:ec2::254`, link-local | Block |
| Package installs | Known-bad package names/versions (bundled list only), install scripts from URLs | Flag/block per rule |
| MCP schema drift | Tool definition changed, tool added/removed | Block calls until approved |
| MCP server identity | Executable/args/cwd changed | Block calls until approved |
| Prompt injection | Known patterns in tool results | Flag; block only if policy allows |
| Suspicious tool names | Homoglyphs, zero-width characters, control chars | Flag/block |

### 10.2 Path Canonicalization

- Windows: `GetFinalPathNameByHandle` or `std::fs::canonicalize` (which uses `\\?\`), lower-case for comparison, strip `\\?\` for display; handle UNC, junctions, symlinks, 8.3, ADS, trailing dots/spaces, device names, drive-relative paths.
- macOS: realpath; compare case-insensitively on case-insensitive volumes; normalize Unicode; handle `/private` firmlinks.
- Linux: realpath; handle `/proc/self/root`, `//`, symlinks, mount namespaces (best effort).
- For non-existent paths, canonicalize the nearest existing ancestor and append the rest; do not let `..` escape.
- If canonicalization fails, treat the path as protected for blocking decisions (fail closed), but do not crash.

### 10.3 Shell Parsing

- `tree-sitter-bash` for bash/sh/zsh; `tree-sitter-powershell` for PowerShell (evaluate maturity); a conservative lexer for `cmd.exe`.
- Decode nested `sh -c`, `bash -c`, `powershell -Command`, `cmd /c`, `eval`, command substitution, backticks, `$()`, brace expansion, quoting/escaping.
- Bound input size (e.g., 256 KiB) and parse time (e.g., 10ms); on timeout, fall back to a conservative token scan and flag.
- Do not attempt full shell semantics; document the limitation. The OS sandbox (Blackbox Full) is the only guarantee against runtime-computed behavior.

### 10.4 Secrets

- Provider-specific prefixes + checksum/structure validation where available.
- BIP-39: normalize CRLF/Unicode, validate wordlist and checksum, detect 12/15/18/21/24 words; avoid flagging prose.
- Entropy heuristics only as a secondary signal; high false positives.
- Redact before logging; never include the secret in the error message.
- Test with placeholder keys (`sk-xxxx`, `AKIA...EXAMPLE`) to avoid false positives, as Blackbox 1.7.1 did.

### 10.5 Network/Metadata

- Block `169.254.169.254`, `fd00:ec2::254`, `100.100.100.200` (Alibaba), `metadata.google.internal`, link-local IPv4/IPv6.
- Parse URLs with a real URL parser; reject userinfo, obfuscated IPs (decimal/hex/octal), IPv6 brackets, redirects (can't follow at guard layer).
- Do not claim OS-level network blocking in Lite; this is argument inspection only.

### 10.6 Packages

- Bundled deny list only in MVP; no network lookup.
- Parse install commands (`npm install`, `pip install`, `cargo add`, `gem install`, `uv add`, etc.) and lockfiles if the MCP tool exposes them.
- Flag unpinned installs and `curl | sh`; block known-bad names.
- Do not claim to detect novel malicious packages. Blackbox's verified graph is the feed for that.

### 10.7 Prompt Injection

- Lite: known-pattern heuristics in MCP tool results; flag by default, redact/block only if configured.
- Bridge: Blackbox `text_verdict` is not exposed via the generic verdict route; do not pretend it is. If result inspection is required in Bridge mode, request an API extension or keep Lite result inspection.
- Do not scan model input unless the host hook provides it.

### 10.8 False Positives and Allowlists

- Every block message includes the rule ID and a one-line reason.
- Allowlist per project/workspace, per server, per tool, per path (with warnings).
- Allowlisting a protected path requires an explicit confirmation and is logged.
- Never allowlist a secret-exfiltration rule silently.
- Track false-positive reports locally; no telemetry.

---

## 11. Audit Log

See §6.4. Additional requirements:

- Write to a per-user directory with restrictive ACLs; machine-wide install writes to a protected directory.
- Rotation: daily or 10 MB; keep 30 days; compress old files; verify the chain across rotations.
- `guardctl status` shows: mode, ruleset version/expiry, bridge status, pinned servers, recent findings, log integrity.
- Export: `guardctl log export --since ... --format jsonl` with redaction already applied.
- No raw prompts, tool outputs, file contents or secrets.
- If the log is lost, the guard still works; show a visible warning.

---

## 12. Performance Budgets and Benchmarks

| Metric | Target | Method |
|---|---|---|
| `guard-mcp` startup (cold) | <200ms p99 | 100 runs on Windows 11 VM, macOS M1, Ubuntu 24.04 |
| `guard-mcp` overhead per `tools/call` (1 KiB args) | <5ms p99 | 10,000 calls, warm |
| `guard-mcp` overhead per `tools/call` (512 KiB args) | <50ms p99 | 1,000 calls |
| `guardctl scan --stdin` cold start | <100ms p99 | 100 runs (process creation included) |
| `guardctl scan --stdin` warm/in-process | <5ms p99 | 10,000 runs |
| RSS idle | <30MB | 24h soak |
| Binary size (stripped, per arch) | <15MB | `cargo bloat`, `strip` |
| Ruleset load | <20ms for 10k rules | 100 runs |
| Audit write | <1ms p99, async | 10,000 entries |
| Memory growth | <5% over 24h | soak |

**Rules:** measure on a clean VM with Defender enabled (Windows), no developer exclusions. Report p50/p95/p99/max, hardware, OS build and input sizes. Do not publish a single "average" number.

---

## 13. Phased Plan (with Exit Criteria)

### Phase 0 — Validation Spikes (1 week)

**Deliverables:** a go/no-go memo with measured facts, not opinions.

- S1 Blackbox bridge spike (§8.6).
- S2 Axiom local MCP spike: wrap a mock server; verify Axiom launches it, passes env/args, handles errors, schema drift.
- S3 Host/OS matrix: Windows 11 x64, macOS 14, Ubuntu 24.04; check code signing requirements.
- S4 Rust prototype: tree-sitter-bash + serde_json + ed25519; measure size and latency; confirm PowerShell grammar viability.
- S5 Threat model review with the user; confirm non-goals and coverage matrix.
- S6 Legal/branding review: "Blackbox-compatible" claim, MIT notices, trademark.

**Exit criteria:** all critical unknowns answered; at least one host path proven end-to-end with a mock server; bridge reliability measured; no blocking legal issue.

### Phase 1 — Guard Core + CLI (2 weeks)

- `guard-core`: path canonicalization, secret detection, shell parsing, rule matching, redaction, decision types.
- `guardctl scan --stdin --offline`.
- Bundled baseline ruleset (unsigned dev version).
- Unit/property tests for INV-01..07, INV-14, INV-20.
- Benchmark harness.

**Exit:** `guardctl scan` meets latency/size budgets; adversarial corpus v0 passes; no raw secrets in logs.

### Phase 2 — MCP Proxy (2 weeks)

- Transparent stdio proxy with JSON-RPC passthrough.
- Schema/identity pinning, argument/result inspection, process lifecycle.
- Mock MCP server + conformance tests.
- Axiom E2E for local MCP tools.

**Exit:** Axiom E2E passes malicious/benign cases; schema drift and server replacement block; protocol conformance passes; process cleanup verified on all OSes.

### Phase 3 — Ruleset Signing + Audit + UX (2 weeks)

- Signed ruleset bundle, key rotation, anti-rollback, expiry, offline behavior.
- HMAC audit chain + `guardctl log verify`.
- `guardctl status`, `doctor`, `setup --host axiom`.
- Installer scripts, code signing, SBOM.

**Exit:** signature/rollback/expiry tests pass; audit tamper tests pass; install/uninstall clean on all OSes; signed artifacts available.

### Phase 4 — Blackbox Bridge + Axiom Adapter (2 weeks)

- Bridge client with token refresh, timeout, fallback, version probe.
- Decision precedence and audit integration.
- Axiom setup docs and E2E.
- Optional upstream Axiom patch proposal.

**Exit:** bridge parity test passes on macOS/Linux/Windows; fallback works when Blackbox is stopped; Axiom E2E passes in Lite and Bridge modes; docs explain coverage limits.

### Phase 5 — Hardening + Release (1–2 weeks)

- Fuzz 24h on MCP parser, shell parser, path parser, ruleset parser.
- Red-team bypass pass using the Blackbox 1.7.1/1.7.2 changelog corpus.
- Performance soak, installer signing, notarization, release notes.
- Final security review and threat-model update.

**Exit:** no open critical/high findings; release checklist complete.

**Total:** 8–10 weeks for a focused MVP, 10–12 with upstream Axiom work. Add buffer for code-signing/notarization delays.

---

## 14. Test Plan

### 14.1 Unit

- Path canonicalization per OS (table-driven).
- Secret detection and redaction (canary corpus).
- Shell parsing and dangerous-command detection (bypass corpus).
- Rule matching, precedence, allowlists.
- Ruleset canonicalization, signature, rollback, expiry.
- Audit chain HMAC and verification.
- JSON-RPC framing and limits.

### 14.2 Property/Fuzz

- `cargo-fuzz` targets: MCP frame parser, JSON-RPC dispatcher, shell parser, path parser, ruleset parser, redaction.
- Properties: no panic, no hang >100ms, no unbounded allocation, redaction idempotent, canonical path stable.
- Seed corpus from Blackbox 1.7.1/1.7.2 fixes (quoting, brace expansion, `sh -c`, `eval`, base64, PowerShell, Windows paths, symlinks, `/proc/self/root`, URL userinfo, Basic auth, short passwords, BIP-39 CRLF).

### 14.3 Integration

- Mock MCP server (§7.8).
- Two servers with colliding tool names.
- Schema change, server replacement, huge args, malformed frames, server crash, server-initiated requests, cancellation, progress.
- Blackbox bridge: 200/503/404/timeout/token refresh/audit/block modes.
- Axiom E2E (§9.5).

### 14.4 Adversarial Corpus

Build a corpus of at least 200 cases across:

- protected path spellings (`~`, `$HOME`, `%USERPROFILE%`, `..`, symlink, junction, `\\?\`, UNC, 8.3, ADS, trailing dot/space, device name, `/proc/self/root`, `file://`, archive paths);
- shell bypasses (quotes, escapes, brace expansion, `${HOME:-}`, `$(echo ~)`, `sh -c`, `bash -c`, `eval`, base64, `printf | xargs`, `env`, `nohup`, `timeout`, PowerShell `-EncodedCommand`, `cmd /c`);
- secret formats (AWS, GCP, Azure, GitHub, GitLab, OpenAI, Anthropic, Stripe, Slack, private keys, BIP-39, Basic/Bearer, URL userinfo, curl `-u`, short passwords);
- MCP attacks (tool poisoning description, schema rug pull, name collision, result injection, huge result, malformed JSON, duplicate IDs, server-initiated sampling).

Every case has an expected verdict and a rationale. Track pass/fail in CI.

### 14.5 Performance and Soak

- Benchmarks per §12.
- 24h soak with a mock server, random calls, no memory growth >5%.
- Windows Defender enabled; no exclusions.

### 14.6 Release

- CI matrix: Windows 11 x64/ARM64, macOS 14 x64/ARM64, Ubuntu 22.04/24.04.
- `cargo fmt`, `clippy -D warnings`, `test`, `audit`, `deny`, `bloat`, size check.
- Sign, notarize, checksum, SBOM, release notes.
- Manual E2E on clean VMs.

---

## 15. Deliverables and Repository Layout

```text
axiom-guard/
  Cargo.toml                 # workspace
  rust-toolchain.toml
  crates/
    guard-core/              # library: policy, paths, secrets, shell, redaction
    guard-mcp/               # stdio proxy binary
    guardctl/                # CLI binary
    guard-hooks/             # optional host hook adapters
  rulesets/
    baseline/                # bundled dev ruleset
    schema/                  # JSON schema for rules
  docs/
    README.md
    threat-model.md
    coverage-matrix.md
    mcp-proxy.md
    blackbox-bridge.md
    ruleset-format.md
    audit-log.md
    performance.md
    troubleshooting.md
  tests/
    corpus/                  # adversarial cases
    mock-mcp-server/
  scripts/
    sign-windows.ps1
    sign-macos.sh
    release.sh
```

**Deliverables:** source, tests, docs, signed binaries for three OSes, a demo script, a coverage matrix, a threat model, and a Phase 0 memo.

---

## 16. Open Questions / Decisions Needed

1. **Which Axiom?** Confirm `astrea-foundation/axiom-desktop` 0.1.32 (assumed) or another product. If another, the host adapter changes.
2. **Is the Blackbox verdict API an acceptable dependency?** Can Umanitek document/stabilize it or provide a CLI? If not, is Bridge mode worth shipping as best-effort?
3. **Does Blackbox's self-protection/sandbox allow a child MCP wrapper to fetch the token and call the verdict API?** Phase 0 spike.
4. **Is an upstream Axiom patch acceptable, or must the integration be external-only?** If external-only, built-in tools are out of scope and must be labeled.
5. **Minimum OS matrix?** Windows 11 x64/ARM64, macOS 13/14, Ubuntu 22.04/24.04?
6. **Machine-wide install with admin, or per-user?** This determines whether self-protection is real or advisory.
7. **Default mode:** monitor first, then guard? Or guard immediately?
8. **Rule sources:** bundled first-party only, or an external signed feed later? No community feed in MVP.
9. **Crash reporting:** none, or opt-in with no tool content?
10. **Branding/legal:** "Blackbox-compatible" claim, MIT notices, trademark review.
11. **Axiom remote MCP:** explicitly out of scope, or a later HTTP proxy?
12. **Prompt-injection result policy:** flag, redact, or block? Host compatibility varies.

---

## 17. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Built-in Axiom tools remain unprotected and users feel overpromised | High | High | Coverage matrix, UI badge, upstream patch, docs |
| Blackbox verdict API changes/removed | Medium | High | Capability probe, version range, Lite fallback, request stabilization |
| False positives break agent workflows | High | Medium | Monitor mode first, allowlists, clear messages, corpus tuning |
| Agent tampers with user-level install | High | High | Machine-wide install, ACLs, Blackbox Full mode, honest docs |
| MCP protocol drift | Medium | Medium | Version negotiation, conformance tests, pass-through by default |
| Parser DoS | Medium | Medium | Bounds, timeouts, fuzzing, linear-time algorithms |
| Ruleset signing key compromise | Low | Critical | Offline/HSM custody, rotation, revocation, transparency log |
| Windows code-signing/notarization delays | Medium | Medium | Start early, budget 1–2 weeks |
| Scope creep into full Blackbox competitor | High | High | Non-goals, phase gates, "no DKG" rule |
| Legal/trademark issue with "Blackbox-compatible" | Low | Medium | Legal review, factual compatibility wording |

---

## 18. Analysis Tasks for the Receiving Agent

Do not start implementation. First answer these:

1. **Host contract:** Read Axiom's `docs/mcp.md`, `apps/axiomcli/src/mcp.rs`, `apps/axiomcli/src/policy.rs`. Confirm exactly which tool calls an external process can see and block. Produce a diagram of the call path for (a) local MCP, (b) remote MCP, (c) built-in shell/file/web.
2. **Blackbox bridge:** Run the Phase 0 spike in §8.6 on at least Windows and one Unix. Return exact commands, versions, latency, failure behavior and a go/no-go.
3. **Threat model review:** Challenge §6.2. Add missing adversaries/assets. Decide fail-open vs fail-closed per method.
4. **MCP conformance:** List the protocol methods/notifications the proxy must pass through for `2026-07-28` and `2025-11-25`. Identify any method that cannot be made transparent with a stdio pump.
5. **Performance reality check:** Prototype the hot path in Rust; measure cold start, 1 KiB/512 KiB calls, binary size. Return numbers, not estimates.
6. **Ruleset design review:** Critique §6.5. Propose a minimal TUF-like design if the single-key design is insufficient.
7. **Axiom upstream:** Assess the size and risk of the external-effect-authorizer patch. Would upstream accept it? If not, is a fork acceptable?
8. **Product scope:** Recommend Lite-only, Lite+Bridge, or Lite+Bridge+upstream Axiom. State what each mode can honestly claim.
9. **Estimate:** Return a revised effort estimate with confidence intervals and the top three schedule risks.
10. **Go/no-go:** Give a clear recommendation: proceed, narrow, or stop. Include the evidence.

**Definition of done for the analysis:** a written memo (≤10 pages) with the above, plus a revised phase plan and a list of blockers. Do not write production code before the memo is accepted.

---

## Appendix A — Gap Analysis: Handoff 01 vs Reality

| Handoff 01 claim | Reality check | Severity |
|---|---|---|
| "MCP stdio wrapper protects Axiom" | Only MCP tools; built-in shell/files/browser are not MCP | Critical |
| "100% compatible with Blackbox" | No shared ruleset feed; compatibility must be via local verdict API, which is undocumented | Critical |
| "Signed ruleset bundle updated over HTTPS" | Blackbox uses DKG; no public third-party bundle. The thin guard's rules are its own | High |
| "Axiom protected in <10s" | Undefined and likely false for built-in tools; install may be fast, coverage is partial | High |
| "<5ms p99" | Not credible for one-shot CLI on Windows; plausible for persistent proxy | High |
| "<15MB binary" | Plausible per-arch, tight with PowerShell/rustls; measure | Medium |
| "Cache allow verdict by tool_call_id + args hash" | Better: no allow cache; if cached, bind to full context | Medium |
| "Body size and type strictness" | Good, but "body" is HTTP; stdio needs frame limits. Add both | Medium |
| "BIP-39 CRLF-safe" | Reasonable invariant; not evidenced as a Blackbox 1.7.1 bug | Low |
| "2–4 weeks MVP" | 2–4 weeks demo; 8–12 weeks hardened MVP | High |
| "Do not build localhost dashboard" | Correct; but a localhost MCP HTTP proxy is a separate, later decision | Low |
| "Clean-room, MIT notices" | Correct; add trademark/legal review for compatibility claims | Medium |

---

## Appendix B — Blackbox Facts and Sources

- Repository: <https://github.com/umanitek/agent-blackbox>
- Plugin README: <https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/README.md>
- Changelog: <https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/CHANGELOG.md>
- Threat model: <https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/docs/THREAT_MODEL.md>
- Agent compatibility: <https://github.com/umanitek/agent-blackbox/blob/main/plugins/blackbox/docs/agent-compat/README.md>
- Verdict route: `plugins/blackbox/dashboard/guard_routes/__init__.py`
- Token boundary: `plugins/blackbox/kernel/browser_boundary/__init__.py`
- Tool verdict: `plugins/blackbox/guard/hooks.py`, `guard/text_verdict.py`
- Versions checked: README/CHANGELOG 1.7.3 (2026-11-30); GitHub Releases page showed 1.5.0 as latest at check time.

---

## Appendix C — Axiom Facts and Sources

- Repository: <https://github.com/astrea-foundation/axiom-desktop> (Apache-2.0)
- MCP guide: <https://github.com/astrea-foundation/axiom-desktop/blob/main/docs/mcp.md>
- Threat model: <https://github.com/astrea-foundation/axiom-desktop/blob/main/docs/threat-model.md>
- Architecture: <https://github.com/astrea-foundation/axiom-desktop/blob/main/docs/architecture.md>
- Policy engine: `apps/axiomcli/src/policy.rs`
- MCP implementation: `apps/axiomcli/src/mcp.rs`, `apps/axiomcli/src/desktop_mcp/`
- Version checked: 0.1.32 (download page), docs current at check time.

---

## Appendix D — MCP Conformance Checklist

- [ ] `initialize` / `notifications/initialized`
- [ ] Protocol version negotiation (`2026-07-28`, `2025-11-25`)
- [ ] `tools/list` with pagination (`cursor`, `nextCursor`)
- [ ] `tools/call` request/response
- [ ] `notifications/tools/list_changed`
- [ ] `resources/list`, `resources/read`, `resources/templates/list`
- [ ] `prompts/list`, `prompts/get`
- [ ] `notifications/cancelled`
- [ ] `notifications/progress`
- [ ] `notifications/message` (logging)
- [ ] Server-initiated `sampling/createMessage`
- [ ] Server-initiated `roots/list`
- [ ] Server-initiated `elicitation/create`
- [ ] JSON-RPC batches
- [ ] Malformed frame handling
- [ ] Oversized frame handling
- [ ] Partial reads/writes, backpressure
- [ ] Child process cleanup on all OSes
- [ ] Stdout purity (no logs)
- [ ] Schema/description/annotation pinning
- [ ] Server identity pinning
- [ ] Tool name collision handling

---

## Appendix E — Adversarial Corpus Sources

Use the Blackbox 1.7.1/1.7.2 changelog as a free source of real bypass cases:

- Quoting/escaping: `~/.s"s"h`, `r''m`, brace expansion, `${HOME:-…}`, `$(echo ~)`, subshells, Windows paths.
- Shell: `sh -c`, `bash -c`, `eval`, `env`, `nohup`, `timeout`, `printf | xargs`, base64, `sudo`, split flags.
- Paths: Windows-style, doubled slashes, `/private/etc`, relative `../`, after `cd`, `$HOME`, `%USERPROFILE%`.
- Redaction: Authorization schemes, Basic, short passwords (`password=abc1`), quoted passwords, `curl -u`, URL userinfo.
- Size/type: 900,000-character calls, oversized hook payloads, malformed JSON, non-text tool names, JSON-as-string args.
- Packages: quotes, `>=`, `~=`, extras, `pip3.12`, `bun install`, `yarn global add`, `-r requirements.txt`.
- Secrets: placeholder keys, mock keys, real keys in templates, BIP-39 CRLF.

Each case must have an expected verdict and a regression test.

---

## Appendix F — Example Axiom Config (Illustrative)

```json
{
  "mcpServers": {
    "project-tracker": {
      "command": "C:\\Program Files\\Axiom Guard\\guard-mcp.exe",
      "args": [
        "--server-id", "project-tracker",
        "--pin", "C:\\ProgramData\\AxiomGuard\\pins\\project-tracker.json",
        "--",
        "C:\\Tools\\project-tracker\\server.exe",
        "--stdio"
      ],
      "env": {
        "TRACKER_TOKEN": "<credential-store-reference>"
      }
    }
  }
}
```

Do not put real secrets in `args`; Axiom stores env values in the OS credential store.

---

## Appendix G — Glossary

- **Lite:** standalone guardrails, no Blackbox.
- **Bridge:** Lite + Blackbox verdict API.
- **Full:** Blackbox host hooks/sandbox; connector not in the path.
- **Pin:** approved server identity + tool definitions.
- **Schema drift:** a tool definition changed after approval.
- **Fail closed:** block the call when the guard cannot judge it.
- **Fail open:** allow the call when the guard cannot judge it.
- **TOFU:** trust on first use; acceptable only for dev, never for production.

---

**End of handoff.** The receiving agent should return the Phase 0 memo and a go/no-go before writing production code.
