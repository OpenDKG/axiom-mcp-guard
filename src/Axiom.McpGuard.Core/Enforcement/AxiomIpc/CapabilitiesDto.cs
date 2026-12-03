// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Enforcement.AxiomIpc;

/// <summary>Subset of Axiom's capabilities result used by the connector doctor.</summary>
public sealed record CapabilitiesResponse
{
    public int ProtocolVersion { get; init; }

    public string[] Commands { get; init; } = [];

    public bool Monitoring { get; init; }

    public bool FirewallWrites { get; init; }

    public string? Milestone { get; init; }
}
