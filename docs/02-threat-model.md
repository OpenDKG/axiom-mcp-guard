# Threat model

## Assets

- Protected files and secrets (SSH keys, `.env`, wallets, cloud credentials, tokens).
- Workspace integrity (files, shell state, MCP server configuration).
- MCP tool definitions and server identity (supply-chain integrity).
- Axiom enforcement receipts and evidence integrity.
- User trust in the "protected / advisory / degraded" labels.

## Adversaries

| ID | Adversary | Capability |
|---|---|---|
| A1 | Compromised agent / prompt injection | Controls tool calls and arguments; can read/write files and run shell commands with the user's rights |
| A2 | Malicious MCP server | Controls tool schemas, descriptions, results, notifications and task results |
| A3 | Supply-chain attacker | Replaces an MCP server binary or its args |
| A4 | Local unprivileged process | Tampers with per-user shim, pins, config or evidence |
| A5 | Network attacker | Only relevant to future remote MCP; out of scope for stdio v0.1 |

## Goals

- G1: A protected path or secret in a tool argument is blocked before the server sees it.
- G2: A tool definition or server identity change requires explicit re-approval.
- G3: MRTR `inputRequests` cannot phish credentials; retry `arguments`/`inputResponses` are inspected.
- G4: `tasks/get` results are inspected, not treated as a bypass.
- G5: Every decision is recorded in Axiom's evidence/receipt chain with redacted data.
- G6: A guard failure is visible and either fail-closed (default) or explicitly fail-open.
- G7: The UI never claims a protection the current boundary cannot enforce.

## Non-goals

- Root/SYSTEM attacker, kernel compromise, physical access.
- A user intentionally disabling the guard.
- A full OS sandbox or network firewall (Axiom's domain).
- Novel malware detection without a threat feed (Blackbox's domain).
- Remote MCP HTTP/OAuth (future).
- Per-user shim tamper-proofing (advisory only).

## Key risks and mitigations

| Risk | Mitigation |
|---|---|
| Per-user shim replaced or bypassed | Machine-wide `%ProgramFiles%` mode; service fingerprints MCP configs; advisory label otherwise |
| Agent edits host MCP config to remove wrapper | Periodic config fingerprint + UI drift alert; host-level policy where available |
| Malicious schema/description (tool poisoning) | Full-definition hash + explicit approval |
| MRTR phishing | Inspect `inputRequests`; flag credential requests; inspect retry inputs |
| Task bypass | Inspect `tasks/get`/`tasks/update` |
| `subscriptions/listen` change hidden | Pin invalidation on `toolsListChanged`; block calls until approval |
| Path confusion (user vs SYSTEM) | User-side canonicalization; pass resolved NT path + SID; impersonation if needed |
| Fail-open drift | Default fail-closed for calls; explicit `--fail-open`; `DEGRADED` state |
| Evidence tampering | Hash-chained Axiom receipts; HMAC/ACL for local evidence; no raw secrets |
