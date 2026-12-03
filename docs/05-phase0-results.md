# Phase 0 results (local Windows 11 x64)

Date: 2026-12-03.

## Build and tests

| Check | Result |
|---|---|
| `dotnet build Axiom.McpGuard.slnx -c Release` | Passed, 0 warnings, 0 errors |
| `dotnet test tests/Axiom.McpGuard.Tests -c Release` | **83 passed**, 0 failed |
| NativeAOT publish `-r win-x64` | Passed |
| NativeAOT binary size | **4.98 MiB** (`Axiom.McpGuard.exe`) |
| Cold `--version` start (20 runs) | min 15.4 ms, avg **19.5 ms**, max 78.9 ms |
| Proxy RSS after 800 ms with legacy mock server | **8.0 MiB** |

These are local measurements on the development machine. The clean-VM performance is below.

## Functional smoke

`scripts/smoke.ps1` (legacy mock server, trust-on-first-use):

- `initialize` passes through.
- `tools/list` passes through and creates the pin.
- `safe_echo` passes through and returns `hello`.
- `read_file` with a `.ssh/id_rsa` path is blocked with `PATH-001`.
- `agent-evidence.jsonl` is written.

## Modern MCP smoke

`ModernProxyIntegrationTests` (modern mock server):

- `server/discover` passes through.
- `tools/list` passes through with `_meta` on the request.
- `tools/call` `mrtr` returns `input_required` with a credential request; the proxy blocks it with `MRTR-CREDENTIAL-PHISH`.
- `tools/call` `task` passes through with a task handle.
- `tasks/get` result is blocked with `SECRET-AWS`.

## Axiom IPC E2E

`AxiomServiceE2ETests` starts `Axiom.McpGuard.AxiomStub` on a named pipe and proves:

- `mcp.verify_pin` approves all tools except `read_file`;
- `safe_echo` is allowed;
- `read_file` is blocked by the service-owned pin (`PIN-CHANGED`);
- `run_command` with `blocked-target` is blocked by `enforcement.evaluate` (`AXIOM-STUB-BLOCK`).

The stub is contract-faithful, not the production `Axiom.Service`. See `docs/07-axiom-e2e.md`.

## Evidence chain

`--evidence-chain` writes an HMAC-SHA256 sidecar linked to each evidence line. `evidence verify`
detects edits, deletion, insertion and reordering; `EvidenceChainTests` covers a valid chain and
both tamper cases. The key is a local 32-byte file (0600 on Unix); OS credential-store storage is a
follow-up.

## Clean VM performance

The `Win11-E2E` VM (Windows 11 26300.9974, 8 vCPU / 8 GiB, Defender enabled, VirtualBox headless)
ran the published NativeAOT binary against a Python mock MCP server:

- real-MCP smoke and protected-path block: **PASS**;
- cold `--version` start: avg **45.8 ms** (min 35.0, max 112.6);
- proxy RSS: **10.1 MiB**;
- 1 KiB p99: **1.772 ms** (10,000 iterations);
- 512 KiB p99: **28.758-33.382 ms** across three 2,000-iteration runs (p50 ~20.3 ms).

Both p99 targets (<5 ms at 1 KiB, <50 ms at 512 KiB) are met on the clean VM. See
`docs/21-clean-vm-results.md` and `docs/10-benchmarks.md`.

## What is not measured yet

- 24-hour soak and memory growth. A 30-second local soak showed +3.0% and a 5-minute soak showed
  10.0 → 10.8 MiB (+8.0%) in `docs/12-soak.md`; this is short evidence, not a 24-hour release soak.
- Axiom production service E2E (the guard-side client, DTOs and stub E2E are implemented).
- Blackbox signal path (existing Axiom Python bridge vs HTTP verdict route).
- `subscriptions/listen` long-lived stream behavior with a real modern server.
- Remote MCP HTTP (out of scope).
