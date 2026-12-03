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
`--evidence-key <path>` is given. The key is 32 random bytes. On Unix it is created `0600`; on
Windows it inherits the user's ACL.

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

- A same-user attacker can read the key file; this is detection, not a hardware-backed guarantee.
  Moving the key to DPAPI/Keychain/Secret Service is a follow-up.
- With the chain enabled, the evidence file is not rotated (rotation would break the one-to-one
  evidence/chain pairing). Archive both files together.
- The chain covers the evidence JSON line, not the MCP tool arguments or results (those are never
  stored raw).
