# Connector verification

- Started: 2026-12-03T19:29:56.0064544+01:00
- Machine: WINDOWS-10
- OS: Microsoft Windows NT 10.0.19044.0
- PowerShell: 5.1.19041.7844

## Build

```text
Determining projects to restore...
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\Axiom.McpGuard.Core.csproj (in 161 ms).
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\Axiom.McpGuard.csproj (in 433 ms).
  3 of 5 projects are up-to-date for restore.
  Axiom.McpGuard.Core -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\bin\Release\net10.0\Axiom.McpGuard.Core.dll
  Axiom.McpGuard.AxiomStub -> D:\Websites\Software\Thin guard connector\tools\Axiom.McpGuard.AxiomStub\bin\Release\net10.0\Axiom.McpGuard.AxiomStub.dll
  Axiom.McpGuard.MockServer -> D:\Websites\Software\Thin guard connector\tools\Axiom.McpGuard.MockServer\bin\Release\net10.0\Axiom.McpGuard.MockServer.dll
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\bin\Release\net10.0\Axiom.McpGuard.dll
  Axiom.McpGuard.Tests -> D:\Websites\Software\Thin guard connector\tests\Axiom.McpGuard.Tests\bin\Release\net10.0\Axiom.McpGuard.Tests.dll

Build succeeded.
    0 Warning(s)
    0 Error(s)

Time Elapsed 00:00:05.67
```

## Tests

```text
Test run for D:\Websites\Software\Thin guard connector\tests\Axiom.McpGuard.Tests\bin\Release\net10.0\Axiom.McpGuard.Tests.dll (.NETCoreApp,Version=v10.0)
A total of 1 test files matched the specified pattern.

Passed!  - Failed:     0, Passed:    79, Skipped:     0, Total:    79, Duration: 1 s - Axiom.McpGuard.Tests.dll (net10.0)
```

## NativeAOT publish

```text
Determining projects to restore...
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\Axiom.McpGuard.Core.csproj (in 509 ms).
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\Axiom.McpGuard.csproj (in 509 ms).
  Axiom.McpGuard.Core -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\bin\Release\net10.0\Axiom.McpGuard.Core.dll
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\bin\Release\net10.0\win-x64\Axiom.McpGuard.dll
  Generating native code
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\dist\
```

## Artifact

- Path: `D:\Websites\Software\Thin guard connector\dist\Axiom.McpGuard.exe`
- Size: 4.98 MiB (5217280 bytes)
- SHA256: `F328281EE16B608F2CFB3E1838EFFAB09963137072AA1F0E51B906F5CE0B9644`

## 1 KiB benchmark

```text
case=large payload=1100 bytes iterations=10000
min=0.251 ms  mean=0.312 ms  p50=0.311 ms  p95=0.362 ms  p99=0.504 ms  max=1.245 ms
```

## 512 KiB benchmark

```text
case=large payload=524364 bytes iterations=1000
min=3.377 ms  mean=3.761 ms  p50=3.723 ms  p95=4.193 ms  p99=4.499 ms  max=4.957 ms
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
- Finished: 2026-12-03T19:31:03.4206322+01:00
