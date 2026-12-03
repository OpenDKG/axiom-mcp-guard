# Architecture

## Component diagram

```text
MCP client (Claude Code, Codex, Cursor, OpenCode, ...)
  │  newline-delimited JSON-RPC over stdio
  ▼
Axiom.McpGuard.exe (NativeAOT, user session)
  ├─ JsonRpcFramer               read/write, size caps, stdout purity
  ├─ McpEraDetector              passive: initialize → legacy; _meta/server/discover → modern
  ├─ ToolPinStore                full tool-definition hashes + server identity
  ├─ ArgumentInspector           paths, secrets, shell, URLs
  ├─ ResultInspector             secrets, prompt injection, size
  ├─ MrtrInspector               inputRequests, retry arguments, inputResponses
  ├─ TaskInspector               tasks/get + tasks/update
  ├─ PinInvalidator              subscriptions/listen + legacy tools/list_changed
  ├─ VerdictProvider
  │    ├─ LocalVerdictProvider
  │    └─ AxiomIpcVerdictProvider → \\.\pipe\Axiom.Service.v1
  ├─ EvidenceWriter              %LOCALAPPDATA%\Axiom\agent-evidence.jsonl shape
  └─ ChildProcessHost            stdin/stdout/stderr, Job Object / process group
        │
        ▼
  Real MCP server (stdio)
```

## Request flow

1. Client sends a frame.
2. The proxy parses it for inspection but forwards the original bytes when allowed.
3. `initialize` marks the session legacy; `server/discover` or `_meta` marks it modern. The proxy never sends a probe.
4. `tools/list` responses are hashed and compared with the pin. New/changed/removed tools are unapproved until the user approves.
5. `tools/call`:
   - pin check;
   - argument inspection;
   - local verdict / Axiom `enforcement.evaluate` with `McpContext`;
   - block → JSON-RPC error; allow → forward.
6. Server response:
   - `resultType: "input_required"` → inspect `inputRequests`; keep the call pending; allow the client's retry; inspect retry `arguments` and `inputResponses`.
   - `resultType: "complete"` or legacy result → inspect result content.
   - `tasks/get` → inspect the task result; `tasks/update` → inspect inputs.
   - `subscriptions/listen` / legacy `tools/list_changed` → invalidate the pin.
7. The proxy records an `agent-evidence.jsonl`-compatible event with hashes and redacted summaries.

## Trust boundaries

| Boundary | Trust | Notes |
|---|---|---|
| Client ↔ proxy | Client is trusted to run the agent; the agent may be compromised | Validate every frame; do not trust the client's claims about the server |
| Proxy ↔ server | Untrusted | Every schema, description, result and notification is hostile |
| Proxy ↔ Axiom service | Local privileged service, authenticated named pipe | Same-user SID; verdicts and receipts are authoritative when available |
| Proxy ↔ Blackbox | Optional local security authority | Use Axiom's existing path first; HTTP route is a fallback |
| Proxy ↔ user | User is trusted; agent is not | Per-user shim is advisory; machine-wide ACL is protected mode |

## Failure policy

- `tools/call` that cannot be judged: **fail closed** by default (`--fail-closed`); `--fail-open` is explicit and labelled.
- `tools/list`, `resources/list`, `prompts/list`: allow listing, mark unapproved; calls remain blocked.
- Axiom service unavailable: local verdict; if local cannot judge, fail closed for calls.
- Blackbox unavailable: local verdict; record `DEGRADED`, not "protected".
- Result inspection failure: pass through with `guardStatus: "inspection_failed"` and a visible warning; do not corrupt the protocol.
- Process crash: close the child, return an error to the client; never leave an orphan server.

## NativeAOT

- `PublishAot=true`, `InvariantGlobalization=true`, `IlcOptimizationPreference=Size`.
- No reflection-based JSON serialization on the hot path; use `JsonNode`/`JsonDocument` and source-generated contexts for DTOs.
- AOT removes the managed `DOTNET_STARTUP_HOOKS` / DLL-planting vectors; it does not solve the config-removal bypass.

## Why not Rust for v0.1

Axiom is .NET, owns the service and the IPC client, and already has the guard and evidence pipeline. A C# NativeAOT proxy reuses those and avoids a second toolchain, installer and signing pipeline. Rust remains the right choice for a standalone cross-platform connector, not for an Axiom-internal MCP adapter.
