# Axiom IPC contract (MCP)

**Guard status:** implemented guard-side and validated against `Axiom.McpGuard.AxiomStub`.
**Production service status:** `enforcement.evaluate` already exists in `Axiom.Service`;
`mcp.verify_pin` is the next service-side change.

The proxy contains a same-user named-pipe client for `enforcement.evaluate` with an additive
`McpContext`, and for `mcp.verify_pin`. This document is the contract the Axiom service should adopt
in the MCP milestone.

## `mcp.verify_pin`

Called at proxy start, after `tools/list`, and after a `tools/list_changed` /
`toolsListChanged` notification.

Request payload:

```json
{
  "serverId": "project-tracker",
  "executablePath": "C:\\Tools\\project-tracker\\server.exe",
  "executableSha256": "...",
  "argsSha256": "...",
  "cwd": "C:\\work",
  "envKeys": ["PATH", "HOME"],
  "protocolEra": "2026-07-28",
  "tools": [
    {
      "name": "read_file",
      "definitionSha256": "...",
      "description": "Read a file",
      "inputSchemaSha256": "..."
    }
  ]
}
```

Response payload:

```json
{
  "pinRevision": 7,
  "approved": ["read_file"],
  "blocked": ["new_tool"],
  "reason": "new_tool is new or changed",
  "requiresApproval": true
}
```

The service owns the pin store. The proxy must not be the only holder of an approved pin in a
protected installation.

## `enforcement.evaluate` with `McpContext`

The existing request keeps its current shape; MCP adds an optional object:

```json
{
  "requestId": "01J...",
  "agentId": "mcp:project-tracker",
  "sessionId": "...",
  "hostAdapter": "mcp-guard",
  "hostVersion": "0.1.0",
  "kind": "ToolCall",
  "target": "read_file",
  "processPath": "C:\\Tools\\project-tracker\\server.exe",
  "utcTime": "2026-12-03T...",
  "guardAvailable": false,
  "guardBlock": false,
  "hostSupportsDeny": true,
  "mcpContext": {
    "serverId": "project-tracker",
    "mcpTool": "read_file",
    "toolSchemaHash": "...",
    "argumentsHash": "...",
    "serverExecutableHash": "...",
    "protocolEra": "2026-07-28",
    "pinRevision": 7
  }
}
```

The existing `EnforcementVerdictDto` is unchanged. Every MCP decision therefore gets an
`EnforcementReceiptV1` entry and the same policy engine as other host adapters.

## Compatibility

- The current Axiom service ignores unknown JSON properties, so a proxy may send `mcpContext`
  before the service consumes it. It must not assume the service used it; the proxy should require
  the service to advertise `mcp.verify_pin` / `mcpContext` in its capabilities before claiming
  "Axiom-enforced".
- If the service does not advertise the new command, the proxy falls back to the local pin store and
  local verdicts and reports `DEGRADED`.
- The named pipe is same-user only; no HTTP listener is added.

## Why two commands

- Pinning is a lifecycle operation: it happens on `tools/list` and list-change notifications, not on
  every call.
- Tool calls are policy operations: they need the existing receipt chain and policy evaluator.
- Mixing them into one command would either put pin storage in the hot path or bypass receipts.
