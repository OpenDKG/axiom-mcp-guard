// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Proxy;

public sealed record ProxyOptions
{
    public required string ServerId { get; init; }

    public required string PinPath { get; init; }

    public required string EvidencePath { get; init; }

    public required string ExecutablePath { get; init; }

    public IReadOnlyList<string> Arguments { get; init; } = [];

    public required string Cwd { get; init; }

    public bool AuditOnly { get; init; }

    public bool FailClosed { get; init; } = true;

    public bool TrustOnFirstUse { get; init; }

    public string? EvidenceChainPath { get; init; }

    public string? EvidenceKeyPath { get; init; }

    public IReadOnlyList<string> ProtectedPatterns { get; init; } = [];

    public string SessionId { get; init; } = string.Empty;

    public string HostVersion { get; init; } = "0.1.0-phase0";
}
