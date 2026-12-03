# Short soak result

`scripts/soak.ps1` starts the published NativeAOT guard with the legacy mock server, performs
`tools/list`, then sends a `safe_echo` tool call every two seconds and samples the guard process RSS.

## Local result (2026-12-03, Windows 11 x64 dev machine)

| Metric | Value |
|---|---|
| Duration | 30 s |
| Samples | 15 |
| Calls | 15 |
| RSS first | 10.4 MiB |
| RSS last | 10.7 MiB |
| RSS max | 10.7 MiB |
| Growth | +2.9% |

That is a smoke-level soak, not a 24-hour release soak. It shows no obvious leak in the short run;
a 24-hour run on a clean VM is still required.

```powershell
.\scripts\soak.ps1 -Seconds 30 -IntervalSeconds 2
```

The script uses the published `dist/Axiom.McpGuard.exe` (run `scripts/publish.ps1` first) and the
mock MCP server. It never touches the network or a real MCP server.
