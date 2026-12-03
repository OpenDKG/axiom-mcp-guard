# Short soak result

`scripts/soak.ps1` starts the published NativeAOT guard with the legacy mock server, performs
`tools/list`, then sends a `safe_echo` tool call every two seconds and samples the guard process RSS.

## Local results (2026-12-03, Windows 11 x64 dev machine)

| Duration | Samples | Calls | RSS first | RSS last | RSS max | Growth |
|---|---:|---:|---:|---:|---:|---:|
| 30 s | 15 | 15 | 9.9 MiB | 10.2 MiB | 10.2 MiB | +3.0% |
| 5 min | 60 | 60 | 10.0 MiB | 10.8 MiB | 10.8 MiB | +8.0% |

The 5-minute run stayed below the 10% growth threshold but is close to it. That is still short
evidence, not a 24-hour release soak; run `scripts/soak.ps1 -Seconds 86400 -IntervalSeconds 30` on a
clean VM for release.

```powershell
.\scripts\soak.ps1 -Seconds 30 -IntervalSeconds 2
```

The script uses the published `dist/Axiom.McpGuard.exe` (run `scripts/publish.ps1` first) and the
mock MCP server. It never touches the network or a real MCP server.
