# Install the connector

The connector is a single NativeAOT executable. No Python, Node, Docker or .NET runtime is needed on
the target machine.

## Publish

```powershell
.\scripts\publish.ps1
```

This writes `dist\Axiom.McpGuard.exe` and prints its SHA-256. Measure it on the target OS before
shipping.

## Install

Per-user (advisory):

```powershell
.\scripts\install.ps1
```

Machine-wide (protected, needs an elevated PowerShell):

```powershell
.\scripts\install.ps1 -Machine
```

The script copies the executable, creates a `pins` directory and prints an MCP client configuration
snippet. It does **not** edit an MCP client configuration automatically.

## Configure an MCP server

Replace the placeholders in the printed snippet:

```json
{
  "command": "C:\\Program Files\\AxiomMcpGuard\\Axiom.McpGuard.exe",
  "args": [
    "--server-id", "project-tracker",
    "--pin", "C:\\Program Files\\AxiomMcpGuard\\pins\\project-tracker.json",
    "--evidence", "C:\\Program Files\\AxiomMcpGuard\\agent-evidence.jsonl",
    "--",
    "C:\\Tools\\project-tracker\\server.exe", "--stdio"
  ]
}
```

Start without `--trust-on-first-use`, then review and approve the tools:

```powershell
& 'C:\Program Files\AxiomMcpGuard\Axiom.McpGuard.exe' pins list --pin 'C:\Program Files\AxiomMcpGuard\pins\project-tracker.json'
& 'C:\Program Files\AxiomMcpGuard\Axiom.McpGuard.exe' pins approve --pin 'C:\Program Files\AxiomMcpGuard\pins\project-tracker.json' --tool read_file
```

## Advisory vs protected

- **Per-user** (`%LOCALAPPDATA%\Programs\AxiomMcpGuard`): convenient, but a same-user agent can
  replace the executable or edit the MCP configuration. Treat it as advisory.
- **Machine-wide** (`%ProgramFiles%\AxiomMcpGuard`): requires admin and gives the binary a protected
  ACL. The MCP configuration itself still needs to be protected by the host or by Axiom's config
  fingerprinting.
- The connector never claims a per-user install is tamper-proof. See `docs/02-threat-model.md`.

## Uninstall

```powershell
.\scripts\uninstall.ps1
.\scripts\uninstall.ps1 -Machine -RemoveData
```

Pins and evidence are kept unless `-RemoveData` is given.

## Check

```powershell
& 'C:\Program Files\AxiomMcpGuard\Axiom.McpGuard.exe' doctor --pin 'C:\Program Files\AxiomMcpGuard\pins\project-tracker.json'
```
