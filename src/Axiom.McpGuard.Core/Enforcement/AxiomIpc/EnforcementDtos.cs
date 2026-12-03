// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Enforcement.AxiomIpc;

/// <summary>
/// Additive MCP context for the existing Axiom enforcement contract. The current Axiom service
/// ignores unknown properties; a service that advertises this context consumes them.
/// </summary>
public sealed record McpContext
{
    public required string ServerId { get; init; }

    public required string McpTool { get; init; }

    public required string ToolSchemaHash { get; init; }

    public required string ArgumentsHash { get; init; }

    public required string ServerExecutableHash { get; init; }

    public required string ProtocolEra { get; init; }

    public required int PinRevision { get; init; }
}

/// <summary>
/// Mirrors Axiom's EnforcementEvaluateRequest with the optional MCP context. Keep the existing
/// property names and JSON shape so an unmodified Axiom service can deserialize it.
/// </summary>
public sealed record EnforcementEvaluateRequest
{
    public required string RequestId { get; init; }

    public required string AgentId { get; init; }

    public string? SessionId { get; init; }

    public string? HostAdapter { get; init; }

    public string? HostVersion { get; init; }

    public required string Kind { get; init; }

    public string? Target { get; init; }

    public string? ProcessPath { get; init; }

    public string? ParentRequestId { get; init; }

    public DateTimeOffset UtcTime { get; init; }

    public bool GuardAvailable { get; init; }

    public bool GuardBlock { get; init; }

    public string? GuardSignalId { get; init; }

    public bool CommunityOnly { get; init; }

    public bool HostSupportsDeny { get; init; }

    public McpContext? McpContext { get; init; }
}

public sealed record VerifyPinTool
{
    public required string Name { get; init; }

    public required string DefinitionSha256 { get; init; }

    public string? Description { get; init; }

    public string? InputSchemaSha256 { get; init; }
}

public sealed record VerifyPinRequest
{
    public required string ServerId { get; init; }

    public required string ExecutablePath { get; init; }

    public required string ExecutableSha256 { get; init; }

    public required string ArgsSha256 { get; init; }

    public required string Cwd { get; init; }

    public required string[] EnvKeys { get; init; }

    public required string ProtocolEra { get; init; }

    public required VerifyPinTool[] Tools { get; init; }
}

public sealed record VerifyPinResponse
{
    public required int PinRevision { get; init; }

    public required string[] Approved { get; init; }

    public required string[] Blocked { get; init; }

    public required string Reason { get; init; }

    public required bool RequiresApproval { get; init; }
}

/// <summary>Mirrors Axiom's EnforcementVerdictDto.</summary>
public sealed record EnforcementVerdictDto
{
    public required string RequestId { get; init; }

    public required string Decision { get; init; }

    public required string RuleId { get; init; }

    public required string ReasonCode { get; init; }

    public required string AvailableStrength { get; init; }

    public bool RequireUserApproval { get; init; }

    public bool CanEnforce { get; init; }

    public string? BlackboxSignalId { get; init; }

    public required DateTimeOffset EvaluatedUtc { get; init; }

    public string? PolicyRevision { get; init; }

    public string? ReceiptResult { get; init; }
}
