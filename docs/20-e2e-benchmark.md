# End-to-end stdio benchmark

`scripts/e2e-benchmark.ps1` measures the full path:

```text
PowerShell -> guard stdin -> MCP proxy -> mock MCP server -> guard stdout -> PowerShell
```

It is intentionally not a clean-VM benchmark: PowerShell serialization and process I/O are included.

## Local result (2026-12-03, Windows 11 x64 dev machine)

| Payload | Calls | p50 | p95 | p99 | Max |
|---|---:|---:|---:|---:|---:|
| 1 KiB | 500 | 1.684 ms | 1.905 ms | **2.012 ms** | 15.218 ms |
| 512 KiB | 100 | 33.334 ms | 40.545 ms | **44.233 ms** | 47.773 ms |

The 512 KiB p99 is just under the 50 ms target after removing a duplicate secret scan per argument
string. A clean Windows 11 VM with Defender enabled and a 24-hour soak are still required for release.

## Run

```powershell
.\scripts\e2e-benchmark.ps1
```

The script starts the published `dist/Axiom.McpGuard.exe` with the mock MCP server, warms up, then
sends repeated `safe_echo` calls. It never touches the network or a real MCP server.

## What this does not prove

- No real AI client (Cursor, Claude Code, Codex, OpenCode) is in the loop.
- No Windows Defender process-start overhead because the guard is one long-lived process.
- No 24-hour memory or descriptor behavior.
- The mock server is trivial; a real server adds its own latency.
