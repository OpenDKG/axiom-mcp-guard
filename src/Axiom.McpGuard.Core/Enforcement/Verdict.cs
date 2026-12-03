// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using Axiom.McpGuard.Core.Inspection;
using Axiom.McpGuard.Core.Pinning;

namespace Axiom.McpGuard.Core.Enforcement;

public enum GuardDecision
{
    Allow,
    Flag,
    Block,
    Unavailable,
}

public sealed record GuardVerdict(
    GuardDecision Decision,
    string RuleId,
    string Reason,
    bool CanEnforce,
    string Source)
{
    public static GuardVerdict Allow(string source = "local") =>
        new(GuardDecision.Allow, string.Empty, "allowed", true, source);

    public static GuardVerdict Unavailable(string source, string reason) =>
        new(GuardDecision.Unavailable, RuleIds.GuardError, reason, false, source);
}

public sealed record ToolCallContext(
    string ServerId,
    string ToolName,
    string Target,
    string ArgumentsHash,
    string SchemaHash,
    string ExecutablePath,
    string ServerExecutableHash,
    string ProtocolEra,
    int PinRevision,
    string SessionId,
    JsonElement Arguments,
    InspectionResult Inspection,
    PinEvaluation PinEvaluation);

public interface IVerdictProvider
{
    Task<GuardVerdict> EvaluateAsync(ToolCallContext context, CancellationToken cancellationToken);
}

public sealed class LocalVerdictProvider : IVerdictProvider
{
    public Task<GuardVerdict> EvaluateAsync(ToolCallContext context, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (context.PinEvaluation.ServerIdentityChanged)
        {
            return Task.FromResult(new GuardVerdict(
                GuardDecision.Block,
                RuleIds.PinServerChanged,
                "The MCP server identity changed; re-approve the server and its tools.",
                true,
                "local-pin"));
        }

        if (context.PinEvaluation.HasUnapproved)
        {
            return Task.FromResult(new GuardVerdict(
                GuardDecision.Block,
                RuleIds.PinChanged,
                "The MCP tool definition is new or changed; re-approve it before use.",
                true,
                "local-pin"));
        }

        var blocking = context.Inspection.Findings.FirstOrDefault(finding => finding.Action == FindingAction.Block);
        if (blocking is not null)
        {
            return Task.FromResult(new GuardVerdict(
                GuardDecision.Block,
                blocking.RuleId,
                blocking.Detail,
                true,
                "local"));
        }

        var flagged = context.Inspection.Findings.FirstOrDefault(finding => finding.Action == FindingAction.Flag);
        if (flagged is not null)
        {
            return Task.FromResult(new GuardVerdict(
                GuardDecision.Flag,
                flagged.RuleId,
                flagged.Detail,
                true,
                "local"));
        }

        return Task.FromResult(GuardVerdict.Allow());
    }
}
