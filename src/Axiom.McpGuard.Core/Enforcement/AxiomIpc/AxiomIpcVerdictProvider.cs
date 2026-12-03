// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Inspection;

namespace Axiom.McpGuard.Core.Enforcement.AxiomIpc;

/// <summary>
/// Combines local findings with Axiom's enforcement verdict. A local block always wins; Axiom's
/// block/ask is honored when it can be enforced; an unavailable service falls back to local
/// findings and reports the degradation.
/// </summary>
public sealed class AxiomIpcVerdictProvider(
    AxiomIpcClient? client = null,
    LocalVerdictProvider? local = null) : IVerdictProvider
{
    private readonly AxiomIpcClient _client = client ?? new AxiomIpcClient();
    private readonly LocalVerdictProvider _local = local ?? new LocalVerdictProvider();
    private bool _serviceAvailable;

    public bool ServiceAvailable
    {
        get => Volatile.Read(ref _serviceAvailable);
        private set => Volatile.Write(ref _serviceAvailable, value);
    }

    public async Task<GuardVerdict> EvaluateAsync(ToolCallContext context, CancellationToken cancellationToken)
    {
        var localVerdict = await _local.EvaluateAsync(context, cancellationToken).ConfigureAwait(false);
        if (localVerdict.Decision == GuardDecision.Block)
        {
            return localVerdict;
        }

        var request = new EnforcementEvaluateRequest
        {
            RequestId = Guid.NewGuid().ToString("N"),
            AgentId = $"mcp:{context.ServerId}",
            SessionId = context.SessionId,
            HostAdapter = "mcp-guard",
            HostVersion = "0.1.0-phase0",
            Kind = "ToolCall",
            Target = context.Target,
            ProcessPath = context.ExecutablePath,
            UtcTime = DateTimeOffset.UtcNow,
            GuardAvailable = false,
            GuardBlock = false,
            HostSupportsDeny = true,
            McpContext = new McpContext
            {
                ServerId = context.ServerId,
                McpTool = context.ToolName,
                ToolSchemaHash = context.SchemaHash,
                ArgumentsHash = context.ArgumentsHash,
                ServerExecutableHash = context.ServerExecutableHash,
                ProtocolEra = context.ProtocolEra,
                PinRevision = context.PinRevision,
            },
        };

        try
        {
            var verdict = await _client.EvaluateAsync(request, cancellationToken).ConfigureAwait(false);
            ServiceAvailable = true;
            return Map(verdict, localVerdict);
        }
        catch (IpcClientException exception)
        {
            ServiceAvailable = false;
            return GuardVerdict.Unavailable("axiom-ipc", exception.Message);
        }
    }

    private static GuardVerdict Map(EnforcementVerdictDto verdict, GuardVerdict localVerdict)
    {
        var decision = verdict.Decision.Trim().ToLowerInvariant();
        return decision switch
        {
            "block" => new GuardVerdict(
                GuardDecision.Block,
                string.IsNullOrWhiteSpace(verdict.RuleId) ? RuleIds.GuardError : verdict.RuleId,
                string.IsNullOrWhiteSpace(verdict.ReasonCode) ? "Axiom policy blocked this tool call." : verdict.ReasonCode,
                verdict.CanEnforce,
                "axiom"),
            "ask" => new GuardVerdict(
                verdict.CanEnforce ? GuardDecision.Block : GuardDecision.Flag,
                string.IsNullOrWhiteSpace(verdict.RuleId) ? RuleIds.GuardError : verdict.RuleId,
                "Axiom policy requires user approval for this tool call.",
                verdict.CanEnforce,
                "axiom"),
            "audit" => localVerdict,
            "allow" => localVerdict.Decision == GuardDecision.Flag ? localVerdict : GuardVerdict.Allow("axiom"),
            _ => localVerdict.Decision == GuardDecision.Flag
                ? localVerdict
                : GuardVerdict.Unavailable("axiom-ipc", "Axiom returned an unavailable verdict."),
        };
    }
}
