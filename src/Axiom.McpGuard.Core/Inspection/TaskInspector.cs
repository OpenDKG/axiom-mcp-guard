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
    private readonly ResultInspector _results = results ?? new ResultInspector();
    private readonly MrtrInspector _mrtr = mrtr ?? new MrtrInspector();

    public InspectionResult InspectGetResult(JsonElement result, string cwd) =>
        _results.Inspect(result, cwd);

    public InspectionResult InspectUpdate(JsonElement parameters, string cwd)
    {
        if (parameters.ValueKind != JsonValueKind.Object)
        {
            return InspectionResult.Empty;
        }

        var inspection = _mrtr.InspectRetry(parameters, cwd);
        return inspection.Findings.Count == 0
            ? InspectionResult.Empty
            : new InspectionResult(inspection.Findings
                .GroupBy(finding => (finding.RuleId, finding.Detail))
                .Select(group => group.First())
                .ToArray());
    }
}
