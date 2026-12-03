# Phase 0 results (local Windows 11 x64)

Date: 2026-12-03.

## Build and tests

| Check | Result |
|---|---|
| `dotnet build Axiom.McpGuard.slnx -c Release` | Passed, 0 warnings, 0 errors |
| `dotnet test tests/Axiom.McpGuard.Tests -c Release` | **74 passed**, 0 failed |
| NativeAOT publish `-r win-x64` | Passed |
| NativeAOT binary size | **4.96 MiB** (`Axiom.McpGuard.exe`) |
| Cold `--version` start (20 runs) | min 15.4 ms, avg **19.5 ms**, max 78.9 ms |
| Proxy RSS after 800 ms with legacy mock server | **8.0 MiB** |

These are local measurements on the development machine, not a clean-VM release benchmark. The 1 KiB/512 KiB p99 and 24-hour soak remain to be measured on the target VM matrix.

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

## What is not measured yet

- 1 KiB/512 KiB p99 per-call overhead on a dedicated idle clean VM. The `Win11-E2E` VM passed the
  functional real-MCP and protected-path checks; 1 KiB p99 was 1.930-1.990 ms and 512 KiB p99 was
  96.161-174.812 ms across runs, above the 50 ms target and likely affected by host/VM scheduling.
  See `docs/21-clean-vm-results.md`. Local microbenchmarks are in `docs/10-benchmarks.md` (1 KiB
  p99 0.41-0.59 ms, 512 KiB p99 5.1-12.7 ms); the local end-to-end stdio path is in
  `docs/20-e2e-benchmark.md`.
- 24-hour soak and memory growth. A 30-second local soak showed +3.0% and a 5-minute soak showed
  10.0 → 10.8 MiB (+8.0%) in `docs/12-soak.md`; this is short evidence, not a 24-hour release soak.
- Axiom production service E2E (the guard-side client, DTOs and stub E2E are implemented).
- Blackbox signal path (existing Axiom Python bridge vs HTTP verdict route).
- `subscriptions/listen` long-lived stream behavior with a real modern server.
- Remote MCP HTTP (out of scope).
