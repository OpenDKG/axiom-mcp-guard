// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Conservative secret detection for the MCP surface. It favours known provider shapes and
/// explicit credential syntax over entropy; the value is never written to a finding.
/// </summary>
public sealed partial class SecretDetector
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(50);

    private static readonly (string RuleId, string Label, Regex Pattern, string[] Prefixes)[] Patterns =
    [
        (RuleIds.AwsKey, "AWS access key", new Regex(@"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b", RegexOptions.CultureInvariant, MatchTimeout), ["AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA"]),
        (RuleIds.GitHubToken, "GitHub token", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b", RegexOptions.CultureInvariant, MatchTimeout), ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
        (RuleIds.ProviderKey, "provider API key", new Regex(@"\b(?:sk-(?:proj|svcacct|admin|ant|or-v1)-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{20,})\b", RegexOptions.CultureInvariant, MatchTimeout), ["sk-", "sk_live_", "xox"]),
        (RuleIds.PrivateKey, "private key", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.CultureInvariant, MatchTimeout), ["-----BEGIN"]),
        (RuleIds.Authorization, "authorization header", new Regex(@"\b(?:Bearer|Basic|Digest)\s+(?<cred>[A-Za-z0-9\-._~+/]{8,}=*)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout), ["Bearer", "Basic", "Digest"]),
        (RuleIds.UrlUserInfo, "URL user information", new Regex(@"://(?<cred>[^/\s:@]+:[^/\s@]+)@", RegexOptions.CultureInvariant, MatchTimeout), ["://"]),
        (RuleIds.CurlUser, "curl -u credential", new Regex(@"\bcurl\b[^\r\n]*?\s(?:--user(?:=|\s+)|-u\s+|-u(?=\S+:\S+))(?<cred>""[^""\r\n]+""|'[^'\r\n]+'|\S+)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, MatchTimeout), ["curl"]),
    ];

    private static readonly HashSet<string> PlaceholderFragments = new(StringComparer.OrdinalIgnoreCase)
    {
        "example", "placeholder", "your-key", "your_key", "dummy", "not-a-real", "not_a_real",
        "xxxx", "sample", "test-key", "test_key", "changeme",
    };

    // One multi-pattern scan decides whether any rule can possibly match. Scanning once for all
    // prefixes is much cheaper than running every rule's prefix check over a large tool payload.
    private static readonly AsciiLiteralMatcher AnyPrefix = new(
        Patterns.SelectMany(rule => rule.Prefixes).Distinct(StringComparer.OrdinalIgnoreCase));

    public InspectionResult Inspect(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        if (AnyPrefix.ContainsAny(text))
        {
            foreach (var (ruleId, label, pattern, prefixes) in Patterns)
            {
                if (!HasAnyPrefix(text, prefixes))
                {
                    continue;
                }

                try
                {
                    foreach (Match match in pattern.Matches(text))
                    {
                        if (IsPlaceholder(GetCredentialCandidate(match)))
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
                catch (RegexMatchTimeoutException)
                {
                    // Skip timed-out pattern safely rather than crashing inspection.
                }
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
        if (AnyPrefix.ContainsAny(redacted))
        {
            foreach (var (ruleId, _, pattern, prefixes) in Patterns)
            {
                if (!HasAnyPrefix(redacted, prefixes))
                {
                    continue;
                }

                try
                {
                    redacted = pattern.Replace(redacted, match =>
                        IsPlaceholder(GetCredentialCandidate(match)) ? match.Value : $"[REDACTED:{ruleId}]");
                }
                catch (RegexMatchTimeoutException)
                {
                    // Skip timed-out pattern safely.
                }
            }
        }

        if (LooksLikeSeedPhrase(redacted))
        {
            return $"[REDACTED:{RuleIds.SeedPhrase}]";
        }

        return redacted;
    }

    private static string GetCredentialCandidate(Match match) =>
        match.Groups["cred"].Success ? match.Groups["cred"].Value : match.Value;

    private static bool HasAnyPrefix(string text, string[] prefixes)
    {
        foreach (var prefix in prefixes)
        {
            if (text.Contains(prefix, StringComparison.OrdinalIgnoreCase))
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
        // Bounded scan: a seed phrase has at most 24 candidate words. Stopping at the 25th
        // candidate avoids materialising every word of a large tool payload, which the previous
        // regex/LINQ implementation did even when the value clearly was not a seed phrase.
        const int maxWords = 24;
        var words = new string[maxWords];
        var count = 0;
        var index = 0;
        while (index < text.Length)
        {
            while (index < text.Length && !char.IsAsciiLetter(text[index]))
            {
                index++;
            }

            var start = index;
            var hasUpper = false;
            while (index < text.Length && char.IsAsciiLetter(text[index]))
            {
                hasUpper |= char.IsAsciiLetterUpper(text[index]);
                index++;
            }

            var length = index - start;
            if (length is < 3 or > 8)
            {
                continue;
            }

            if (hasUpper)
            {
                return false;
            }

            if (count == maxWords)
            {
                return false;
            }

            words[count++] = text.Substring(start, length);
        }

        if (count is not (12 or 15 or 18 or 21 or 24))
        {
            return false;
        }

        var distinct = 0;
        for (var current = 0; current < count; current++)
        {
            var unique = true;
            for (var previous = 0; previous < current; previous++)
            {
                if (string.Equals(words[current], words[previous], StringComparison.Ordinal))
                {
                    unique = false;
                    break;
                }
            }

            if (unique && ++distinct >= 8)
            {
                return true;
            }
        }

        return false;
    }
}
