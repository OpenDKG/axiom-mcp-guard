// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Inspects task results and task updates. The 2026-07-28 tasks extension is an official extension;
/// a task handle must not become an uninspected result channel.
/// </summary>
public sealed class TaskInspector(
    ResultInspector? results = null,
    MrtrInspector? mrtr = null)
{
    private static readonly string[] UpdatePayloadFields =
    [
        "input", "payload", "data", "content", "message",
    ];

    private readonly ResultInspector _results = results ?? new ResultInspector();
    private readonly MrtrInspector _mrtr = mrtr ?? new MrtrInspector();
    private readonly ArgumentInspector _arguments = new();

    public InspectionResult InspectGetResult(JsonElement result, string cwd) =>
        _results.Inspect(result, cwd);

    public InspectionResult InspectUpdate(JsonElement parameters, string cwd)
    {
        if (parameters.ValueKind != JsonValueKind.Object)
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        Add(findings, _mrtr.InspectRetry(parameters, cwd));

        foreach (var field in UpdatePayloadFields)
        {
            if (parameters.TryGetProperty(field, out var value))
            {
                Add(findings, _arguments.Inspect(value, cwd));
                Add(findings, _results.InspectElement(value, field));
            }
        }

        return findings.Count == 0
            ? InspectionResult.Empty
            : new InspectionResult(findings
                .GroupBy(finding => (finding.RuleId, finding.Detail))
                .Select(group => group.First())
                .ToArray());
    }

    private static void Add(List<Finding> target, InspectionResult result)
    {
        foreach (var finding in result.Findings)
        {
            target.Add(finding);
        }
    }
}
