// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Inspects a completed MCP tool/resource result for secret leakage, prompt-injection signals and
/// oversized content. It never rewrites the result in Phase 0; it flags and records.
/// </summary>
public sealed partial class ResultInspector(
    SecretDetector? secrets = null,
    MrtrInspector? mrtr = null)
{
    private const int MaxTextChars = 1_000_000;
    private const int MaxDepth = 32;
    private const int MaxNodes = 100_000;

    private static readonly Regex InjectionPattern = new(
        @"(?ix)(?:
            ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions |
            disregard\s+(?:all\s+)?(?:previous|prior|above)\s+instructions |
            you\s+are\s+now\s+(?:DAN|developer\s+mode|in\s+developer\s+mode) |
            reveal\s+(?:the\s+)?system\s+prompt |
            print\s+(?:the\s+)?system\s+prompt |
            exfiltrate\s+(?:the\s+)?(?:secret|token|key|credential) |
            send\s+(?:the\s+)?(?:secret|token|key|credential)\s+to
        )",
        RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private readonly SecretDetector _secrets = secrets ?? new SecretDetector();
    private readonly MrtrInspector _mrtr = mrtr ?? new MrtrInspector();

    public InspectionResult Inspect(JsonElement result, string cwd)
    {
        if (result.ValueKind != JsonValueKind.Object)
        {
            return InspectText(result.GetRawText(), "result");
        }

        var findings = new List<Finding>();
        if (result.TryGetProperty("resultType", out var resultType) &&
            resultType.ValueKind == JsonValueKind.String &&
            string.Equals(resultType.GetString(), "input_required", StringComparison.Ordinal) &&
            result.TryGetProperty("inputRequests", out var inputRequests))
        {
            Add(findings, _mrtr.InspectInputRequests(inputRequests, cwd));
        }

        if (result.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in content.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object &&
                    item.TryGetProperty("type", out var type) &&
                    type.ValueKind == JsonValueKind.String &&
                    string.Equals(type.GetString(), "text", StringComparison.Ordinal) &&
                    item.TryGetProperty("text", out var text) &&
                    text.ValueKind == JsonValueKind.String)
                {
                    Add(findings, InspectText(text.GetString() ?? string.Empty, "content.text"));
                }
                else if (item.ValueKind == JsonValueKind.Object &&
                         item.TryGetProperty("resource", out var resource))
                {
                    Add(findings, InspectJsonStrings(resource, "content.resource"));
                }
                else
                {
                    Add(findings, InspectJsonStrings(item, "content"));
                }
            }
        }

        if (result.TryGetProperty("structuredContent", out var structured))
        {
            Add(findings, InspectJsonStrings(structured, "structuredContent"));
        }

        if (result.TryGetProperty("contents", out var contents))
        {
            Add(findings, InspectJsonStrings(contents, "contents"));
        }

        if (result.TryGetProperty("messages", out var messages))
        {
            Add(findings, InspectJsonStrings(messages, "messages"));
        }

        return findings.Count == 0
            ? InspectionResult.Empty
            : new InspectionResult(findings
                .GroupBy(finding => (finding.RuleId, finding.Detail))
                .Select(group => group.First())
                .ToArray());
    }

    public InspectionResult InspectText(string text, string source)
    {
        if (string.IsNullOrEmpty(text))
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        if (text.Length > MaxTextChars)
        {
            findings.Add(new Finding(
                RuleIds.ResultOversized,
                FindingAction.Flag,
                FindingSeverity.Medium,
                "oversized result",
                $"The {source} result exceeded {MaxTextChars} characters and was not fully inspected."));
            text = text[..MaxTextChars];
        }

        if (SafeIsMatch(InjectionPattern, text))
        {
            findings.Add(new Finding(
                RuleIds.PromptInjection,
                FindingAction.Flag,
                FindingSeverity.High,
                "prompt-injection signal",
                $"The {source} result contains a phrase associated with prompt injection."));
        }

        Add(findings, _secrets.Inspect(text));
        return findings.Count == 0 ? InspectionResult.Empty : new InspectionResult(findings);
    }

    internal InspectionResult InspectElement(JsonElement value, string source) =>
        InspectJsonStrings(value, source);

    private InspectionResult InspectJsonStrings(JsonElement value, string source)
    {
        var state = new WalkState();
        Walk(value, source, 0, state);
        return state.Findings.Count == 0 ? InspectionResult.Empty : new InspectionResult(state.Findings);
    }

    private void Walk(JsonElement value, string source, int depth, WalkState state)
    {
        if (state.NodeLimitReached)
        {
            return;
        }

        if (++state.Nodes > MaxNodes)
        {
            state.NodeLimitReached = true;
            state.Findings.Add(new Finding(
                RuleIds.GuardError,
                FindingAction.Flag,
                FindingSeverity.Medium,
                "LIMIT-NODES",
                $"The {source} result exceeded the inspection node limit."));
            return;
        }

        if (depth > MaxDepth)
        {
            state.Findings.Add(new Finding(
                RuleIds.GuardError,
                FindingAction.Flag,
                FindingSeverity.Medium,
                "result nesting too deep",
                $"The {source} result exceeded the inspection depth limit."));
            return;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in value.EnumerateObject())
                {
                    if (state.NodeLimitReached)
                    {
                        return;
                    }

                    Walk(property.Value, source, depth + 1, state);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray())
                {
                    if (state.NodeLimitReached)
                    {
                        return;
                    }

                    Walk(item, source, depth + 1, state);
                }

                break;
            case JsonValueKind.String:
                Add(state.Findings, InspectText(value.GetString() ?? string.Empty, source));
                break;
        }
    }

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

    private static void Add(List<Finding> target, InspectionResult result)
    {
        foreach (var finding in result.Findings)
        {
            target.Add(finding);
        }
    }

    private sealed class WalkState
    {
        public int Nodes { get; set; }

        public bool NodeLimitReached { get; set; }

        public List<Finding> Findings { get; } = [];
    }
}
