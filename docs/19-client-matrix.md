# Client matrix snippets

`scripts/client-matrix.ps1` prints the MCP wrapper entry for the supported client families. It never
edits a client configuration.

```powershell
.\scripts\client-matrix.ps1 `
  -ServerCommand 'C:\Tools\my-server.exe' `
  -ServerArguments '--stdio' `
  -ServerId 'my-server'
```

It prints:

- a generic JSON `command`/`args` pair for Cursor, Claude Desktop and similar clients;
- a Codex `config.toml` `[mcp_servers.<id>]` entry;
- a note for OpenCode/OpenChamber;
- the extra `--axiom-ipc --axiom-pipe Axiom.Service.v1` flags to add once Axiom.Service exposes
  `mcp.verify_pin`.

## Matrix to test before release

| Client | Config shape | Start check | Safe call | Blocked call |
|---|---|---|---|---|
| Cursor | JSON `mcpServers` | wrapper process | `read_file` inside workspace | `~/.ssh/id_rsa` |
| Claude Code | JSON MCP entry | wrapper process | safe tool | protected path |
| Codex | `config.toml` | `/hooks` unrelated; MCP entry works | safe tool | protected path |
| OpenCode/OpenChamber | JSON/import | wrapper process | safe tool | protected path |

After adding the entry, run:

```powershell
Axiom.McpGuard doctor --pin <pin> --config <client-config> --expect Axiom.McpGuard
```

`doctor` flags a config where the wrapper was removed.

## Direct real-server smoke (2026-12-03, commit `d8eaf93`)

Verified `dist/Axiom.McpGuard.exe` directly in front of `@modelcontextprotocol/server-filesystem`
via `scripts/real-mcp-smoke.ps1`:

- `tools/list`: discovered all 16 real tools (`read_file`, `write_file`, `edit_file`, etc.).
- Safe `read_file` inside workspace: **PASS** (returned file content).
- Protected `read_file` targeting `~/.ssh/id_rsa`: **PASS** (blocked with `-32001` / `PATH-001`).

GUI/CLI host installs (`Cursor`, `Claude Code`, `Codex`, `OpenCode`) are not installed on this
workstation and remain to be verified on a machine with those clients present.
