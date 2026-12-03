# Local pins and Lite-mode approval

When the guard runs without `--axiom-ipc`, the pin file is its source of truth. A tool that is new
or changed is **pending** until you approve it. The proxy still serves `tools/list`; it blocks
`tools/call` for that tool with `PIN-CHANGED` until approval.

## List

```powershell
Axiom.McpGuard pins list --pin .\pins\project-tracker.json
```

Shows the server identity, approved tools and pending tools. Each entry includes the full
tool-definition hash.

## Approve a pending tool

```powershell
Axiom.McpGuard pins approve --pin .\pins\project-tracker.json --tool read_file
```

This moves the pending definition (the hash the proxy just observed) into the approved list.
Run it only after you have reviewed why the tool changed.

## Reject a pending change

```powershell
Axiom.McpGuard pins reject --pin .\pins\project-tracker.json --tool read_file
```

The next `tools/list` will observe the tool again and put it back in the pending list.

## Approve a specific hash

```powershell
Axiom.McpGuard pins approve-hash --pin .\pins\project-tracker.json --tool read_file --hash <sha256>
```

Useful when the tool is not currently running and you have the reviewed hash from an earlier
`pins list` or evidence entry.

## First run

`--trust-on-first-use` approves the whole observed tool set and is intended for development and
initial setup. For a real deployment, start without it, inspect `pins list`, then approve each
tool deliberately.

## Axiom mode

With `--axiom-ipc`, `mcp.verify_pin` from Axiom's service is authoritative. The local commands above
are for Lite mode or for the fallback when Axiom is unavailable.
