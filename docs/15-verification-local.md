# Connector verification

- Started: 2026-12-03T16:33:28.5364569+01:00
- Machine: WINDOWS-10
- OS: Microsoft Windows NT 10.0.19044.0
- PowerShell: 5.1.19041.7844

## Build

```text
Determining projects to restore...
  All projects are up-to-date for restore.
  Axiom.McpGuard.Core -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\bin\Release\net10.0\Axiom.McpGuard.Core.dll
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\bin\Release\net10.0\Axiom.McpGuard.dll
  Axiom.McpGuard.MockServer -> D:\Websites\Software\Thin guard connector\tools\Axiom.McpGuard.MockServer\bin\Release\net10.0\Axiom.McpGuard.MockServer.dll
  Axiom.McpGuard.AxiomStub -> D:\Websites\Software\Thin guard connector\tools\Axiom.McpGuard.AxiomStub\bin\Release\net10.0\Axiom.McpGuard.AxiomStub.dll
  Axiom.McpGuard.Tests -> D:\Websites\Software\Thin guard connector\tests\Axiom.McpGuard.Tests\bin\Release\net10.0\Axiom.McpGuard.Tests.dll

Build succeeded.
    0 Warning(s)
    0 Error(s)

Time Elapsed 00:00:03.29
```

## Tests

```text
Test run for D:\Websites\Software\Thin guard connector\tests\Axiom.McpGuard.Tests\bin\Release\net10.0\Axiom.McpGuard.Tests.dll (.NETCoreApp,Version=v10.0)
A total of 1 test files matched the specified pattern.

Passed!  - Failed:     0, Passed:    49, Skipped:     0, Total:    49, Duration: 952 ms - Axiom.McpGuard.Tests.dll (net10.0)
```

## NativeAOT publish

```text
Determining projects to restore...
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\Axiom.McpGuard.Core.csproj (in 486 ms).
  Restored D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\Axiom.McpGuard.csproj (in 486 ms).
  Axiom.McpGuard.Core -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard.Core\bin\Release\net10.0\Axiom.McpGuard.Core.dll
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\src\Axiom.McpGuard\bin\Release\net10.0\win-x64\Axiom.McpGuard.dll
  Generating native code
  Axiom.McpGuard -> D:\Websites\Software\Thin guard connector\dist\
```

## Artifact

- Path: `D:\Websites\Software\Thin guard connector\dist\Axiom.McpGuard.exe`
- Size: 4.96 MiB (5200896 bytes)
- SHA256: `A0544BBEBF6581CA441DDB2406B8191D69F47CB7496EDD5E082460CDFEB1E09C`

## 1 KiB benchmark

```text
case=large payload=1100 bytes iterations=10000
min=0.276 ms  mean=0.341 ms  p50=0.333 ms  p95=0.389 ms  p99=0.542 ms  max=1.370 ms
```

## 512 KiB benchmark

```text
case=large payload=524364 bytes iterations=1000
min=6.812 ms  mean=7.678 ms  p50=7.635 ms  p95=8.468 ms  p99=10.328 ms  max=13.144 ms
```

## Result

- Build: PASS
- Tests: PASS
- NativeAOT: PASS
- Benchmarks: PASS
- Soak: SKIPPED
- Finished: 2026-12-03T16:34:06.4175786+01:00
