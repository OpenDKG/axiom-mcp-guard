# Connector verification

- Started: 2026-12-03T19:39:36.9043434+01:00
- Machine: WINDOWS-10
- OS: Microsoft Windows NT 10.0.19044.0
- PowerShell: 5.1.19041.7844

## Build

```text
Determining projects to restore...
  All projects are up-to-date for restore.
  Axiom.McpGuard.Core -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\bin\Release\net10.0\Axiom.McpGuard.Core.dll
  Axiom.McpGuard.AxiomStub -> D:\Websites\Software\Thin guard connector\tools\Axiom.McpGuard.AxiomStub\bin\Release\net10.0\Axiom.McpGuard.AxiomStub.dll
  Axiom.McpGuard.MockServer -> D:\Websites\Software\Thin guard connector\tools\Axiom.McpGuard.MockServer\bin\Release\net10.0\Axiom.McpGuard.MockServer.dll
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\bin\Release\net10.0\Axiom.McpGuard.dll
  Axiom.McpGuard.Tests -> D:\Websites\Software\Thin guard connector\tests\Axiom.McpGuard.Tests\bin\Release\net10.0\Axiom.McpGuard.Tests.dll

Build succeeded.
    0 Warning(s)
    0 Error(s)

Time Elapsed 00:00:03.98
```

## Tests

```text
Test run for D:\Websites\Software\Thin guard connector\tests\Axiom.McpGuard.Tests\bin\Release\net10.0\Axiom.McpGuard.Tests.dll (.NETCoreApp,Version=v10.0)
A total of 1 test files matched the specified pattern.

Passed!  - Failed:     0, Passed:    83, Skipped:     0, Total:    83, Duration: 1 s - Axiom.McpGuard.Tests.dll (net10.0)
```

## NativeAOT publish

```text
Determining projects to restore...
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\Axiom.McpGuard.Core.csproj (in 488 ms).
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\Axiom.McpGuard.csproj (in 488 ms).
  Axiom.McpGuard.Core -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\bin\Release\net10.0\Axiom.McpGuard.Core.dll
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\bin\Release\net10.0\win-x64\Axiom.McpGuard.dll
  Generating native code
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\dist\
```

## Artifact

- Path: `D:\Websites\Software\Thin guard connector\dist\Axiom.McpGuard.exe`
- Size: 4.98 MiB (5217280 bytes)
- SHA256: `ACDA918E59B96A30DAAFB7F0A4B86B89779FC3BB1898FF401DD6B785DA88763C`

## 1 KiB benchmark

```text
case=large payload=1100 bytes iterations=10000
min=0.262 ms  mean=0.294 ms  p50=0.285 ms  p95=0.341 ms  p99=0.463 ms  max=1.285 ms
```

## 512 KiB benchmark

```text
case=large payload=524364 bytes iterations=1000
min=3.252 ms  mean=3.694 ms  p50=3.662 ms  p95=4.185 ms  p99=4.478 ms  max=5.253 ms
```

## Soak

```text

```

## Result

- Build: PASS
- Tests: PASS
- NativeAOT: PASS
- Benchmarks: PASS
- Soak: PASS
- Finished: 2026-12-03T19:40:42.1437993+01:00
