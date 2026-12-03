# Real MCP smoke

`scripts/real-mcp-smoke.ps1` starts the guard around a real MCP stdio server, sends `initialize`
(or `server/discover` in modern mode), reads `tools/list` and optionally calls one tool. It does not
use a model or an AI client.

## Legacy server

```powershell
.\scripts\real-mcp-smoke.ps1 `
  -ServerCommand 'C:\Tools\my-mcp-server\server.exe' `
  -ServerArguments '--stdio' `
  -Tool 'read_file' `
  -ArgumentsJson '{"path":"C:\\work\\notes.txt"}'
```

## Modern server

```powershell
.\scripts\real-mcp-smoke.ps1 `
  -ServerCommand 'C:\Tools\my-mcp-server\server.exe' `
  -ServerArguments '--stdio' `
  -Modern `
  -Tool 'read_file' `
  -ArgumentsJson '{"path":"C:\\work\\notes.txt"}'
```

## Self-test with the mock server

```powershell
$dotnet = if ($env:DOTNET_ROOT) { Join-Path $env:DOTNET_ROOT 'dotnet.exe' } else { 'dotnet' }
$mock = Resolve-Path 'tools\Axiom.McpGuard.MockServer\bin\Release\net10.0\Axiom.McpGuard.MockServer.dll'
.\scripts\real-mcp-smoke.ps1 -ServerCommand $dotnet -ServerArguments $mock,'--era','legacy' -Tool safe_echo -ArgumentsJson '{"text":"hello"}'
```

## What it proves

- the guard starts the real server;
- the server's `initialize` or `server/discover` response passes through;
- `tools/list` returns tools and the pin file is created;
- an optional `tools/call` succeeds, or fails with the expected guard error when `-ExpectError` is
  used (for example, a protected path in `read_file`).

It does **not** prove a specific host client (Cursor, Claude Code, Codex, OpenCode) starts the
wrapper. That is the client-matrix step in `docs/14-release-checklist.md`.

## Notes

- PowerShell 5.1 array parameters are easiest when the script is invoked directly, as above. If you
  launch it through `powershell -File`, pass the server arguments as a quoted comma-separated list.
- The script uses `--trust-on-first-use` by default so the optional tool call can run. Pass
  `-NoTrustOnFirstUse` to inspect the pending pin instead.
- `-Guard` can point at the published exe or the framework-dependent `Axiom.McpGuard.dll`.
