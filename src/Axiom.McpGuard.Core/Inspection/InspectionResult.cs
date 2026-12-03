// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Inspection;

public enum FindingAction
{
    Allow,
    Flag,
    Block,
}

public enum FindingSeverity
{
    Info,
    Low,
    Medium,
    High,
    Critical,
}

public sealed record Finding(
    string RuleId,
    FindingAction Action,
    FindingSeverity Severity,
    string Title,
    string Detail);

public sealed record InspectionResult(IReadOnlyList<Finding> Findings)
{
    public static InspectionResult Empty { get; } = new(Array.Empty<Finding>());

    public bool HasBlock => Findings.Any(finding => finding.Action == FindingAction.Block);

    public bool HasFlag => Findings.Any(finding => finding.Action == FindingAction.Flag);

    public FindingAction Action =>
        HasBlock ? FindingAction.Block : HasFlag ? FindingAction.Flag : FindingAction.Allow;

    public static InspectionResult From(params Finding[] findings) => new(findings);

    public InspectionResult Concat(InspectionResult other) =>
        new(Findings.Concat(other.Findings).ToArray());
}
