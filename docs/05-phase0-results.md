# Phase 0 results (local Windows 11 x64)

Date: 2026-12-03.

## Build and tests

| Check | Result |
|---|---|
| `dotnet build Axiom.McpGuard.slnx -c Release` | Passed, 0 warnings, 0 errors |
| `dotnet test tests/Axiom.McpGuard.Tests -c Release` | **33 passed**, 0 failed |
| NativeAOT publish `-r win-x64` | Passed |
| NativeAOT binary size | **4.72 MiB** (`Axiom.McpGuard.exe`) |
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

## What is not measured yet

- 1 KiB/512 KiB p99 per-call overhead on a clean Windows 11 VM with Defender enabled.
- 24-hour soak and memory growth.
- Axiom named-pipe `enforcement.evaluate` against a real Axiom service (the client and DTOs are implemented; no service in this repo).
- Blackbox signal path (existing Axiom Python bridge vs HTTP verdict route).
- `subscriptions/listen` long-lived stream behavior with a real modern server.
- Remote MCP HTTP (out of scope).
