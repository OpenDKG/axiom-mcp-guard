# Local microbenchmarks

`Axiom.McpGuard benchmark` measures the `ArgumentInspector` hot path without starting an MCP server,
using the documented payload sizes.

```powershell
Axiom.McpGuard benchmark --case large --size 1024 --iterations 10000
Axiom.McpGuard benchmark --case large --size 524288 --iterations 1000
Axiom.McpGuard benchmark --case path --iterations 10000
Axiom.McpGuard benchmark --case secret --iterations 10000
Axiom.McpGuard benchmark --case shell --iterations 10000
```

## Local result (2026-12-03, Windows 11 x64 dev machine)

| Payload | Iterations | p50 | p95 | p99 | Max |
|---|---:|---:|---:|---:|---:|
| 1 KiB | 10,000 | 0.333 ms | 0.389 ms | **0.542 ms** | 1.370 ms |
| 512 KiB | 1,000 | 7.635 ms | 8.468 ms | **10.328 ms** | 13.144 ms |

Earlier runs on the same machine were slower (1 KiB p99 1.065 ms, 512 KiB p99 18.960 ms), so treat
these as local indications, not guarantees.

Targets from the plan were <5 ms p99 at 1 KiB and <50 ms p99 at 512 KiB; both pass locally.

## What this does and does not measure

- It measures argument inspection only (path canonicalization, secret regexes, shell heuristics,
  metadata endpoint checks).
- It does **not** include the stdio proxy, JSON-RPC parsing, pin store I/O, the Axiom IPC round trip
  or Windows Defender process-start effects.
- It is not a clean-VM release benchmark. A clean Windows 11 VM with Defender enabled and a 24-hour
  soak are still required before claiming production performance.
- The command never starts an MCP server, reads a pin file or touches the network.
