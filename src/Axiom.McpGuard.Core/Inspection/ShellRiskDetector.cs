// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Bounded shell-risk heuristics. This is not a shell parser; Axiom's existing Python
/// AgentCommandGuard remains the deep parser for agent shell tools. The MCP surface needs a
/// fast, conservative check for the obvious destructive and exfiltration shapes.
/// </summary>
public sealed class ShellRiskDetector
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(50);

    private static readonly (string RuleId, string Label, Regex Pattern)[] Patterns =
    [
        (RuleIds.DestructiveShell, "recursive delete of a root/home path", new Regex(@"\brm\s+(?:-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*|-[A-Za-z]*f[A-Za-z]*r[A-Za-z]*|(?:-[A-Za-z]*r[A-Za-z]*|--recursive)\s+(?:-[A-Za-z]*f[A-Za-z]*|--force)|(?:-[A-Za-z]*f[A-Za-z]*|--force)\s+(?:-[A-Za-z]*r[A-Za-z]*|--recursive))(?:\s+--no-preserve-root)?\s+(?:/\*?|~|\$HOME|%USERPROFILE%)(?=\s|$)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.DestructiveShell, "filesystem format or raw device write", new Regex(@"\b(?:mkfs(?:\.[a-z0-9]+)?|diskpart|format\s+[A-Za-z]:|dd\s+[^\r\n]*of=/dev/)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.RemoteScriptPipe, "remote script piped to an interpreter", new Regex(@"\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:(?:/(?:usr/)?(?:local/)?bin/)?(?:sh|bash|zsh|dash|ksh)|powershell|pwsh|cmd)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.RemoteScriptPipe, "remote script piped to an interpreter", new Regex(@"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\r\n|]*\|\s*(?:iex|invoke-expression)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.EncodedPowerShell, "encoded PowerShell command", new Regex(@"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*?\s-(?:ec|encodedcommand|encoded|encode|encod|enco|enc|en|e)(?=\s|$)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.DestructiveShell, "Windows recursive delete of a drive root", new Regex(@"\b(?:cmd(?:\.exe)?\s+/c\s+)?(?:rd|rmdir|del)\b[^\r\n]*?[""']?[A-Za-z]:\\\*?[""']?(?:\s|$)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.DestructiveShell, "Windows recursive delete of a drive root", new Regex(@"\bremove-item\b[^\r\n]*?(?:-recurse[^\r\n]*?[""']?[A-Za-z]:\\\*?[""']?(?:\s|$)|[""']?[A-Za-z]:\\\*?[""']?\s[^\r\n]*?-recurse\b)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.MetadataEndpoint, "cloud metadata endpoint", new Regex(@"\b(?:169\.254\.169\.254|169\.254\.170\.2|169\.254\.170\.23|fd00:ec2::254|100\.100\.100\.200|metadata\.google\.internal|metadata\.goog)\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
        (RuleIds.DestructiveShell, "reverse shell shape", new Regex(@"\b(?:nc|ncat|netcat)\b[^\r\n]*\s-e\s+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout)),
    ];

    private static readonly Regex MetadataEndpointPattern = new(
        @"\b(?:169\.254\.169\.254|169\.254\.170\.2|169\.254\.170\.23|fd00:ec2::254|100\.100\.100\.200|metadata\.google\.internal|metadata\.goog)\b",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        MatchTimeout);

    private static readonly AsciiLiteralMatcher MetadataHints = new(
        ["169.254", "fd00:ec2", "100.100.100.200", "metadata.goog"]);

    public InspectionResult Inspect(string command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        foreach (var (ruleId, label, pattern) in Patterns)
        {
            if (SafeIsMatch(pattern, command))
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
        MetadataHints.ContainsAny(value) && SafeIsMatch(MetadataEndpointPattern, value);

    private static bool SafeIsMatch(Regex pattern, string input)
    {
        try
        {
            return pattern.IsMatch(input);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }
}
