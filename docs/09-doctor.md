# Connector doctor

`Axiom.McpGuard doctor` checks the connector without starting an MCP server and without changing a
pin.

```powershell
Axiom.McpGuard doctor --pin .\pins\project-tracker.json --evidence .\agent-evidence.jsonl
```

It checks:

- the pin file exists and parses;
- the MCP server executable still matches the pinned SHA-256;
- the evidence path is writable (or its directory exists for first-event creation);
- an MCP client config file still references the guard wrapper (`--config`, `--expect`);
- the HMAC evidence chain (`--chain`, `--chain-key`);
- pending tools that still need approval;
- optionally, whether a local Axiom service is reachable and advertises
  `mcp.verify_pin` + `enforcement.evaluate`.

## Axiom is optional

A missing or older Axiom service is a **warning**, not a failure: Lite mode still works. The doctor
reports exactly which command is missing so you know whether the guard is using Axiom or its local
fallback.

```text
OK   pin file      C:\...\pins\project-tracker.json (8 approved, 1 pending)
WARN pending tools 1 tool(s) require approval
OK   server        C:\Tools\project-tracker\server.exe
OK   evidence      C:\...\agent-evidence.jsonl (writable)
OK   config        C:\Users\me\.cursor\mcp.json (812 bytes): wrapper 'Axiom.McpGuard' present
WARN Axiom         Axiom.Service.v1: missing mcp.verify_pin; Lite fallback is active

Doctor: OK with 2 warning(s)
```

Exit code 0 means no failures. A warning does not block startup; a failure (missing pin, changed
server executable) should be fixed before relying on the guard.

## Options

| Option | Meaning |
|---|---|
| `--pin <path>` | Pin file to inspect |
| `--server <path>` | MCP server executable; defaults to the path in the pin file |
| `--evidence <path>` | Evidence JSONL path to check |
| `--config <path>` | MCP client config file to inspect |
| `--expect <text>` | Wrapper text expected in `--config` (default `Axiom.McpGuard`) |
| `--chain <path>` | Verify the evidence chain sidecar |
| `--chain-key <path>` | HMAC key for `--chain` (default `<evidence>.key`) |
| `--axiom-pipe <name>` | Axiom pipe name (default `Axiom.Service.v1`) |
| `--skip-axiom` | Do not probe the Axiom service |
| `--help` | Usage |
