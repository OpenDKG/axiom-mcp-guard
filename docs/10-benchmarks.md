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
| 1 KiB | 10,000 | 0.311 ms | 0.362 ms | **0.504 ms** | 1.245 ms |
| 512 KiB | 1,000 | 3.723 ms | 4.193 ms | **4.499 ms** | 4.957 ms |

These are from the published NativeAOT binary on 2026-12-03. The optimization replaced the per-rule
prefix scans with one flat ASCII matcher, bounded the seed-phrase scan instead of materialising every
word, and added a literal prefilter before the metadata regex. The 512 KiB p99 fell from 12.656 ms
to 4.499 ms locally, and the clean VM now measures 28.758-33.382 ms p99 (`docs/21-clean-vm-results.md`).

Runs vary with host load; earlier runs measured 1 KiB p99 0.410 ms and 512 KiB p99 5.122 ms, and
earlier still 1 KiB 1.065 ms and 512 KiB 18.960 ms. Treat these as local indications, not guarantees.

Targets from the plan were <5 ms p99 at 1 KiB and <50 ms p99 at 512 KiB; both pass locally and on
the clean VM (`docs/21-clean-vm-results.md`).

## What this does and does not measure

- It measures argument inspection only (path canonicalization, secret regexes, shell heuristics,
  metadata endpoint checks).
- It does **not** include the stdio proxy, JSON-RPC parsing, pin store I/O, the Axiom IPC round trip
  or Windows Defender process-start effects.
- It is not a clean-VM release benchmark. A clean Windows 11 VM with Defender enabled and a 24-hour
  soak are still required before claiming production performance.
- The command never starts an MCP server, reads a pin file or touches the network.
