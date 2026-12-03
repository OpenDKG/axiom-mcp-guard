# Security Policy

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on
`OpenDKG/axiom-mcp-guard` (or `a-51-50/axiom-mcp-guard`) rather than opening a public issue.

Include:
- affected commit or release version;
- minimal reproduction payload (JSON-RPC frame, path, or tool schema);
- expected vs. observed guard decision.

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by
[SignPath Foundation](https://signpath.org/).

- **Maintainers (committers, reviewers, approvers):** OpenDKG / `a-51-50`.
- **Build & signing boundary:** Official Windows x64 NativeAOT releases are built from clean,
  tagged commits on `main` via `.github/workflows/release-signpath.yml`, submitted to SignPath for
  Authenticode signing, and published together with `SHA256SUMS.txt`, `release.json`, `sbom.json`,
  and GitHub Artifact Attestations.
- **Privacy:** `Axiom.McpGuard` collects zero telemetry and makes no external network calls.
