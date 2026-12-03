# Clean Windows 11 VM results

VM: `Win11-E2E` on F:, VirtualBox 7.2.22 headless, snapshot `f029-verified`.

| Item | Value |
|---|---|
| Guest | Windows 11 26300.9974 |
| Guest user | `lab` (admin) |
| CPUs / RAM | 8 vCPU / 8 GiB |
| Python | 3.12.10 |
| Network | NAT |
| Guard | `C:\Temp\Axiom.McpGuard.exe`, published NativeAOT, 4.98 MiB |

## Functional checks

- `real-mcp-smoke.ps1` with a Python mock MCP server: **PASS**
  - `initialize` and `tools/list` returned two tools;
  - `safe_echo` returned `hello`.
- `clean-vm-block-smoke.ps1`: **PASS**
  - `read_file` on the user's SSH key path was blocked with `PATH-001`.

## Measurements

| Metric | Value |
|---|---|
| Cold `--version` start (20 runs) | min 35.0 ms, avg **45.8 ms**, max 112.6 ms |
| Proxy RSS with Python mock server | **10.1 MiB** |
| 1 KiB `ArgumentInspector` p99 | **1.772 ms** (10,000 iterations) |
| 512 KiB `ArgumentInspector` p99 | **28.758-33.382 ms** across three 2,000-iteration runs (p50 20.278-20.321 ms, max 50.686-141.324 ms) |

The 512 KiB and 1 KiB p99 targets (<50 ms and <5 ms) are met on this VM with the current NativeAOT
build. Earlier builds measured 512 KiB p99 96.161-174.812 ms because every rule ran its own prefix
scan over the whole payload; the flat ASCII matcher and bounded seed scan removed that cost. The
worst observed max is still a scheduler spike, so keep treating p99, not max, as the target.

## Commands used

```powershell
# from the host
.\scripts\publish.ps1
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\dist\Axiom.McpGuard.exe C:\Temp\Axiom.McpGuard.exe
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\scripts\real-mcp-smoke.ps1 C:\Temp\real-mcp-smoke.ps1
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\scripts\clean-vm-block-smoke.ps1 C:\Temp\clean-vm-block-smoke.ps1
VBoxManage guestcontrol Win11-E2E copyto --username lab --password <pw> .\scripts\clean-vm-runtime-check.ps1 C:\Temp\clean-vm-runtime-check.ps1

# inside the guest
C:\Temp\Axiom.McpGuard.exe benchmark --case large --size 1024 --iterations 10000
C:\Temp\Axiom.McpGuard.exe benchmark --case large --size 524288 --iterations 2000
powershell -File C:\Temp\real-mcp-smoke.ps1 -Guard C:\Temp\Axiom.McpGuard.exe -ServerCommand python -ServerArguments C:\Temp\mock_mcp.py -Tool safe_echo -ArgumentsJson '{"text":"hello"}'
powershell -File C:\Temp\clean-vm-block-smoke.ps1
powershell -File C:\Temp\clean-vm-runtime-check.ps1
```

The VM was powered off after the run. `C:\Temp` retains the copied test files.
