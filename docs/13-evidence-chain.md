# Evidence chain

By default the connector writes the Axiom-compatible plain JSONL evidence feed. With
`--evidence-chain` it also writes an HMAC-chained sidecar so edits, deletions or reordering are
detectable.

## Enable

```powershell
Axiom.McpGuard --server-id project-tracker `
  --pin .\pins\project-tracker.json `
  --evidence .\agent-evidence.jsonl `
  --evidence-chain `
  -- <real-server.exe> --stdio
```

The sidecar is `agent-evidence.jsonl.chain.jsonl`; the key is `agent-evidence.jsonl.key` unless
`--evidence-key <path>` is given. The key is 32 random bytes. On Windows it is protected with DPAPI
(`CurrentUser` scope, stored in a versioned `DPAPI1` envelope; legacy raw 32-byte keys are migrated
in place atomically). On Unix it is created atomically with `0600` permissions.

## Verify

```powershell
Axiom.McpGuard evidence verify `
  --evidence .\agent-evidence.jsonl `
  --chain .\agent-evidence.jsonl.chain.jsonl `
  --key .\agent-evidence.jsonl.key
```

Exit code 0 means the chain is intact. A changed evidence line, a changed chain entry or a missing
line returns 1 and names the first bad line.

## What it detects

- editing an evidence line;
- deleting or inserting a line;
- reordering lines;
- editing a chain entry without the key.

## Limits

- On Windows, the key is protected with DPAPI `CurrentUser` scope (no raw key on disk), though a
  same-user process can still call `CryptUnprotectData`; this is tamper-evidence, not a
  hardware-backed guarantee. Keychain/Secret Service on macOS/Linux remains a follow-up.
- With the chain enabled, the evidence file is not rotated (rotation would break the one-to-one
  evidence/chain pairing). Archive both files together.
- The chain covers the evidence JSON line, not the MCP tool arguments or results (those are never
  stored raw).
