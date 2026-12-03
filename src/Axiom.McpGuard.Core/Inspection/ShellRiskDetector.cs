// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Bounded shell-risk heuristics. This is not a shell parser; Axiom's existing Python
/// AgentCommandGuard remains the deep parser for agent shell tools. The MCP surface needs a
/// fast, conservative check for the obvious destructive and exfiltration shapes.
/// </summary>
public sealed class ShellRiskDetector
{
    private static readonly (string RuleId, string Label, Regex Pattern)[] Patterns =
    [
        (RuleIds.DestructiveShell, "recursive delete of a root/home path", new Regex(@"\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*|-[A-Za-z]*f[A-Za-z]*r[A-Za-z]*)\s+(?:/|~|\$HOME|%USERPROFILE%)(?=\s|$)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
        (RuleIds.DestructiveShell, "filesystem format or raw device write", new Regex(@"\b(?:mkfs(?:\.[a-z0-9]+)?|diskpart|format\s+[A-Za-z]:|dd\s+[^\r\n]*of=/dev/)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
        (RuleIds.RemoteScriptPipe, "remote script piped to an interpreter", new Regex(@"\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:sh|bash|zsh|dash|ksh|powershell|pwsh|cmd)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
        (RuleIds.EncodedPowerShell, "encoded PowerShell command", new Regex(@"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?(?:-enc|-encodedcommand)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
        (RuleIds.DestructiveShell, "Windows recursive delete of a drive root", new Regex(@"\b(?:cmd(?:\.exe)?\s+/c\s+)?(?:rd|rmdir|del)\b[^\r\n]*?[A-Za-z]:\\(?:\s|$)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
        (RuleIds.MetadataEndpoint, "cloud metadata endpoint", new Regex(@"\b(?:169\.254\.169\.254|fd00:ec2::254|100\.100\.100\.200|metadata\.google\.internal)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
        (RuleIds.DestructiveShell, "reverse shell shape", new Regex(@"\b(?:nc|ncat|netcat)\b[^\r\n]*\s-e\s+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)),
    ];

    private static readonly Regex MetadataEndpointPattern = new(
        @"\b(?:169\.254\.169\.254|fd00:ec2::254|100\.100\.100\.200|metadata\.google\.internal)\b",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

    private static readonly SearchValues<string> MetadataHints = SearchValues.Create(
        ["169.254", "fd00:ec2", "100.100.100.200", "metadata.google.internal"],
        StringComparison.OrdinalIgnoreCase);

    public InspectionResult Inspect(string command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        foreach (var (ruleId, label, pattern) in Patterns)
        {
            if (pattern.IsMatch(command))
            {
                findings.Add(new Finding(
                    ruleId,
                    FindingAction.Block,
                    FindingSeverity.Critical,
                    label,
                    $"The command matches a high-risk shape: {label}."));
            }
        }

        return findings.Count == 0 ? InspectionResult.Empty : new InspectionResult(findings);
    }

    public static bool ContainsMetadataEndpoint(string value) =>
        value.AsSpan().ContainsAny(MetadataHints) && MetadataEndpointPattern.IsMatch(value);
}
