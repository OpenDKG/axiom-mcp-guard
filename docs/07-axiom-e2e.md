# Axiom enforcement E2E (contract-faithful stub)

The guard now implements both sides of the proposed Axiom MCP IPC contract in its own process:

- `mcp.verify_pin` — called after `tools/list` and after a list-change notification.
- `enforcement.evaluate` — called for every `tools/call`, with an optional `McpContext`.

## Why a stub, not the production service

The production `Axiom.Service` starts firewall, DNS, monitoring and host-protection workers and
expects administrator/machine state. Running it in this component repo would be a different
integration project and would make a unit-test run mutate the host firewall. The E2E test therefore
uses `Axiom.McpGuard.AxiomStub`, a contract-faithful same-user named-pipe service that implements the
exact envelope and response shapes the guard consumes.

The guard code uses the same `AxiomIpcClient` it would use against the real service. The only
difference is the process on the other end of the pipe.

## What the E2E proves

`AxiomServiceE2ETests`:

1. Starts the stub with `--block-tool read_file --block-target blocked-target`.
2. Starts the guard with `--axiom-ipc --axiom-pipe <stub-pipe>`.
3. Sends `initialize` and `tools/list`.
4. The guard calls `mcp.verify_pin`; the stub approves every tool except `read_file`.
5. `safe_echo` is allowed and returns `hello`.
6. `read_file` is blocked by the service-owned pin before dispatch (`PIN-CHANGED`).
7. `run_command` with the target `blocked-target` is allowed by the pin but blocked by
   `enforcement.evaluate` (`AXIOM-STUB-BLOCK`).

`AxiomStubTests` additionally proves the `mcp.verify_pin` response is readable by the real client.

## Run it manually

```powershell
dotnet run --project tools/Axiom.McpGuard.AxiomStub -- `
  --pipe Axiom.McpGuard.E2E `
  --block-tool read_file `
  --block-target blocked-target `
  --ready .\stub.ready
```

In another terminal:

```powershell
dotnet run --project src/Axiom.McpGuard -- `
  --server-id e2e `
  --pin .\pins\e2e.json `
  --axiom-ipc `
  --axiom-pipe Axiom.McpGuard.E2E `
  -- dotnet .\tools\Axiom.McpGuard.MockServer\bin\Release\net10.0\Axiom.McpGuard.MockServer.dll --era legacy
```

## Production follow-up

Port `mcp.verify_pin` into `Axiom.Service` (same IPC envelope, same DTOs) and point the guard at the
real `Axiom.Service.v1` pipe. The service should own the pin store and emit `EnforcementReceiptV1`
entries for both the pin decision and the tool-call decision. The guard's `McpContext` already
carries the server/tool/schema/argument/executable hashes and pin revision needed for that receipt.
