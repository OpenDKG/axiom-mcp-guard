# MCP 2026-07-28 conformance notes

This is the proxy behavior contract. It is intentionally conservative: transparent pass-through first, inspection second.

## Era matrix

| Area | Legacy 2025-11-25 | Modern 2026-07-28 | Proxy behavior |
|---|---|---|---|
| Handshake | `initialize` → `notifications/initialized` | None; `_meta` on every request | Pass through; never inject `initialize`; observe the first frame |
| Discovery | None | `server/discover` MUST | Pass through; cache result if the client calls it; never probe first |
| Version mismatch | n/a | `-32022` with `supported` | Pass through; do not rewrite the client's retry |
| Server → client | Server-initiated requests | MRTR `InputRequiredResult` with `inputRequests`/`requestState` | Pass through both; inspect `inputRequests`; inspect retry `arguments` and `inputResponses`; inspect only the final `complete` result |
| List changes | `notifications/tools/list_changed` | `subscriptions/listen` with `toolsListChanged` | Handle both; invalidate the pin |
| Results | No `resultType` | `resultType` required; missing = `complete` for legacy | Tolerate missing; inspect `complete` results and `tasks/get` |
| Cache fields | None | `ttlMs`/`cacheScope` on list/read/discover | Pass through; not security-critical |
| Removed methods | `ping`, `logging/setLevel`, `notifications/roots/list_changed` | Removed; `logLevel` in `_meta` | Pass through; do not rely on them |
| Tasks | None | `io.modelcontextprotocol/tasks`; `tasks/get`, `tasks/update`; no `tasks/list` | Pass through; inspect `tasks/get` and `tasks/update` with the same result/input inspectors |
| Error codes | Implementation-defined | `-32020` HeaderMismatch, `-32021` MissingRequiredClientCapability, `-32022` UnsupportedProtocolVersion; `-32000`..`-32019` implementation-defined | Guard deny uses `-32001` + `data.guard`; never `-32020+` |
| stdio server → client requests | Allowed | MUST NOT; use MRTR | Modern: do not expect requests; legacy: pass through |
| HTTP transport | Streamable HTTP + GET/SSE | No sessions, no GET, no resumability | Out of scope v0.1 |

## Passive era detection

The proxy never sends an unsolicited `server/discover` probe. It observes the first client frame:

- `initialize` → legacy.
- `server/discover` → modern.
- Any request with `params._meta["io.modelcontextprotocol/protocolVersion"]` → modern.
- Anything else → unknown; pass through and keep observing.

If a future option enables an active probe, it must follow the spec: `server/discover`; `DiscoverResult` → modern; recognized modern error → modern; any other error/timeout → legacy, fall back to `initialize`. Do not key the fallback to one error code.

## MRTR handling

1. A response with `result.resultType == "input_required"` is an interim result.
2. Inspect `result.inputRequests`:
   - credential phishing (`.env`, API key, password, seed phrase, private key);
   - prompt injection text;
   - requests for files outside the workspace.
3. Allow the client to gather input and retry the original request.
4. On the retry, inspect:
   - `params.arguments` (may have changed);
   - `params.inputResponses` (may contain secrets or injected content);
   - `params.requestState` only for presence/shape, never parse it.
5. Inspect the final `resultType: "complete"` result.

## Tasks handling

- `tools/call` may return a task handle. Pass it through.
- `tasks/get` result is inspected with the same result inspector.
- `tasks/update` input is inspected with the same input inspector.
- `tasks/list` does not exist in the 2026-07-28 extension; do not synthesize it.
- If the server advertises the tasks extension but the proxy cannot inspect a result, mark `guardStatus: "task_uninspected"` and show a warning; do not silently claim inspection.

## Error contract

Blocked `tools/call`:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "error": {
    "code": -32001,
    "message": "Axiom MCP Guard blocked this tool call: PATH-SSH-001 (protected path).",
    "data": {
      "ruleIds": ["PATH-SSH-001"],
      "severity": "critical",
      "mode": "enforce",
      "serverId": "project-tracker",
      "tool": "read_file"
    }
  }
}
```

No secrets, full paths or raw arguments in the error.

## Stdio rules

- One JSON-RPC message per line, UTF-8, no embedded newlines.
- stdout: only JSON-RPC frames.
- stderr: logs, redacted.
- Max frame: 16 MiB. Max inspected arguments: 512 KiB. Depth: 32. Nodes: 100,000.
- Malformed/oversized `tools/call`: fail closed.
- Process cleanup: Windows Job Object with `KILL_ON_JOB_CLOSE`; Unix process group with SIGTERM→SIGKILL.
