# Clean Windows 11 VM results

VM: `Win11-E2E` on F:, VirtualBox 7.2.22 headless, snapshot `f029-verified`.

| Item | Value |
|---|---|
| Guest | Windows 11 26300.9974 |
| Guest user | `lab` (admin) |
| CPUs / RAM | 8 vCPU / 8 GiB |
| Python | 3.12.10 |
| Network | NAT |
| Guard | `C:\Temp\Axiom.McpGuard.exe`, published NativeAOT, 4.96 MiB |

## Functional checks

- `real-mcp-smoke.ps1` with a Python mock MCP server: **PASS**
  - `initialize` and `tools/list` returned two tools;
  - `safe_echo` returned `hello`.
- `clean-vm-block-smoke.ps1`: **PASS**
  - `read_file` on the user's SSH key path was blocked with `PATH-001`.

## Measurements

| Metric | Value |
|---|---|
| Cold `--version` start (20 runs) | min 36.8 ms, avg **51.2 ms**, max 125.3 ms |
| Proxy RSS with Python mock server | **10.0 MiB** |
| 1 KiB `ArgumentInspector` p99 | **1.930-1.990 ms** across runs |
| 512 KiB `ArgumentInspector` p99 | **96.161-174.812 ms** across two runs (p50 13.9-14.0 ms, max 331-520 ms) |

The 512 KiB p99 is above the 50 ms target on this VM. The p50 stays around 14 ms, while p99 swings
widely, which points to host/VM scheduling noise or Defender work rather than a linear check cost. A
dedicated, idle clean VM run is still required; do not claim the 512 KiB target is met yet.

## Commands used

```powershell
# from the host
.\scripts\publish.ps1
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\dist\Axiom.McpGuard.exe C:\Temp\Axiom.McpGuard.exe
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\scripts\real-mcp-smoke.ps1 C:\Temp\real-mcp-smoke.ps1
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\scripts\clean-vm-block-smoke.ps1 C:\Temp\clean-vm-block-smoke.ps1

# inside the guest
C:\Temp\Axiom.McpGuard.exe benchmark --case large --size 1024 --iterations 1000
C:\Temp\Axiom.McpGuard.exe benchmark --case large --size 524288 --iterations 500
powershell -File C:\Temp\real-mcp-smoke.ps1 -Guard C:\Temp\Axiom.McpGuard.exe -ServerCommand python -ServerArguments C:\Temp\mock_mcp.py -Tool safe_echo -ArgumentsJson '{"text":"hello"}'
powershell -File C:\Temp\clean-vm-block-smoke.ps1
```

The VM was powered off after the run. `C:\Temp` retains the copied test files.
