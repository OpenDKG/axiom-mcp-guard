// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Conservative secret detection for the MCP surface. It favours known provider shapes and
/// explicit credential syntax over entropy; the value is never written to a finding.
/// </summary>
public sealed partial class SecretDetector
{
    private static readonly (string RuleId, string Label, Regex Pattern, string[] Prefixes)[] Patterns =
    [
        (RuleIds.AwsKey, "AWS access key", new Regex(@"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b", RegexOptions.CultureInvariant), ["AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA"]),
        (RuleIds.GitHubToken, "GitHub token", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b", RegexOptions.CultureInvariant), ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
        (RuleIds.ProviderKey, "provider API key", new Regex(@"\b(?:sk-[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_\-]{20,}|xox[baprs]-[A-Za-z0-9\-]{20,})\b", RegexOptions.CultureInvariant), ["sk-", "xox"]),
        (RuleIds.PrivateKey, "private key", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", RegexOptions.CultureInvariant), ["-----BEGIN"]),
        (RuleIds.Authorization, "authorization header", new Regex(@"\b(?:Bearer|Basic|Digest)\s+[A-Za-z0-9\-._~+/]{8,}=*", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase), ["Bearer", "bearer", "BEARER", "Basic", "basic", "BASIC", "Digest", "digest", "DIGEST"]),
        (RuleIds.UrlUserInfo, "URL user information", new Regex(@"://[^/\s:@]+:[^/\s@]+@", RegexOptions.CultureInvariant), ["://"]),
        (RuleIds.CurlUser, "curl -u credential", new Regex(@"\bcurl\b[^\r\n]*?(?:-u|--user)\s+\S+", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase), ["curl", "CURL", "Curl"]),
    ];

    private static readonly HashSet<string> PlaceholderFragments = new(StringComparer.OrdinalIgnoreCase)
    {
        "example", "placeholder", "your-key", "your_key", "dummy", "not-a-real", "not_a_real",
        "xxxx", "sample", "test-key", "test_key", "changeme",
    };

    public InspectionResult Inspect(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        foreach (var (ruleId, label, pattern, prefixes) in Patterns)
        {
            if (!HasAnyPrefix(text, prefixes))
            {
                continue;
            }

            foreach (Match match in pattern.Matches(text))
            {
                if (IsPlaceholder(match.Value))
                {
                    continue;
                }

                findings.Add(new Finding(
                    ruleId,
                    FindingAction.Block,
                    FindingSeverity.Critical,
                    label,
                    $"A {label} was found in the tool data; the value is withheld."));
                break;
            }
        }

        if (LooksLikeSeedPhrase(text))
        {
            findings.Add(new Finding(
                RuleIds.SeedPhrase,
                FindingAction.Block,
                FindingSeverity.Critical,
                "possible BIP-39 seed phrase",
                "A 12/15/18/21/24-word lowercase sequence was found; the value is withheld."));
        }

        return findings.Count == 0 ? InspectionResult.Empty : new InspectionResult(findings);
    }

    public string Redact(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return text;
        }

        var redacted = text;
        foreach (var (ruleId, _, pattern, prefixes) in Patterns)
        {
            if (!HasAnyPrefix(redacted, prefixes))
            {
                continue;
            }

            redacted = pattern.Replace(redacted, match =>
                IsPlaceholder(match.Value) ? match.Value : $"[REDACTED:{ruleId}]");
        }

        return redacted;
    }

    private static bool HasAnyPrefix(string text, string[] prefixes)
    {
        foreach (var prefix in prefixes)
        {
            if (text.Contains(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsPlaceholder(string value) =>
        PlaceholderFragments.Any(fragment => value.Contains(fragment, StringComparison.OrdinalIgnoreCase));

    private static bool LooksLikeSeedPhrase(string text)
    {
        var words = WordRegex().Matches(text)
            .Select(match => match.Value)
            .Where(word => word.Length is >= 3 and <= 8)
            .ToArray();
        if (words.Length is not (12 or 15 or 18 or 21 or 24))
        {
            return false;
        }

        if (words.Any(word => word.Any(char.IsUpper)))
        {
            return false;
        }

        return words.Distinct(StringComparer.Ordinal).Count() >= 8;
    }

    [GeneratedRegex(@"[A-Za-z]+", RegexOptions.CultureInvariant)]
    private static partial Regex WordRegex();
}
