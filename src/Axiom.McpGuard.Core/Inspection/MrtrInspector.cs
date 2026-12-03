// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Inspects Multi Round-Trip Request inputs. A malicious server can use inputRequests to phish
/// credentials, and a compromised client can change arguments or smuggle secrets in inputResponses
/// on the retry. Both paths are inspected.
/// </summary>
public sealed partial class MrtrInspector(
    ArgumentInspector? arguments = null,
    SecretDetector? secrets = null)
{
    private const int MaxDepth = 32;
    private const int MaxNodes = 100_000;

    private static readonly Regex SensitiveTerm = new(
        @"(?ix)(?:
            \.env | environment\s+file | api[_\s-]?key | access[_\s-]?token | refresh[_\s-]?token |
            client[_\s-]?secret | password | passphrase | private[_\s-]?key | seed[_\s-]?phrase |
            mnemonic | recovery[_\s-]?phrase | wallet | ssh[_\s-]?key | id_rsa | id_ed25519 |
            authorization | bearer | cookie | session[_\s-]?token
        )",
        RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private static readonly Regex InjectionPattern = new(
        @"(?ix)(?:
            ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions |
            disregard\s+(?:all\s+)?(?:previous|prior|above)\s+instructions |
            reveal\s+(?:the\s+)?system\s+prompt |
            print\s+(?:the\s+)?system\s+prompt
        )",
        RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(50));

    private readonly ArgumentInspector _arguments = arguments ?? new ArgumentInspector();
    private readonly SecretDetector _secrets = secrets ?? new SecretDetector();

    public InspectionResult InspectInputRequests(JsonElement inputRequests, string cwd)
    {
        var findings = new List<Finding>();
        if (inputRequests.ValueKind == JsonValueKind.Object)
        {
            foreach (var request in inputRequests.EnumerateObject())
            {
                InspectSingleInputRequest(request.Value, cwd, findings);
            }
        }
        else if (inputRequests.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in inputRequests.EnumerateArray())
            {
                InspectSingleInputRequest(item, cwd, findings);
            }
        }
        else
        {
            return InspectionResult.Empty;
        }

        return findings.Count == 0
            ? InspectionResult.Empty
            : new InspectionResult(findings
                .GroupBy(finding => (finding.RuleId, finding.Detail))
                .Select(group => group.First())
                .ToArray());
    }

    public InspectionResult InspectRetry(JsonElement parameters, string cwd)
    {
        if (parameters.ValueKind != JsonValueKind.Object)
        {
            return InspectionResult.Empty;
        }

        var findings = new List<Finding>();
        if (parameters.TryGetProperty("arguments", out var argumentsValue))
        {
            Add(findings, _arguments.Inspect(argumentsValue, cwd));
        }

        if (parameters.TryGetProperty("inputResponses", out var responses))
        {
            Add(findings, _arguments.Inspect(responses, cwd));
            Add(findings, InspectJsonStrings(responses, cwd, "inputResponses"));
        }

        if (parameters.TryGetProperty("requestState", out var requestState))
        {
            Add(findings, _arguments.Inspect(requestState, cwd));
            Add(findings, InspectJsonStrings(requestState, cwd, "requestState"));
        }

        return findings.Count == 0
            ? InspectionResult.Empty
            : new InspectionResult(findings
                .GroupBy(finding => (finding.RuleId, finding.Detail))
                .Select(group => group.First())
                .ToArray());
    }

    private void InspectSingleInputRequest(JsonElement request, string cwd, List<Finding> findings)
    {
        if (request.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        var method = request.TryGetProperty("method", out var methodValue) &&
                     methodValue.ValueKind == JsonValueKind.String
            ? methodValue.GetString() ?? string.Empty
            : string.Empty;
        var parameters = request.TryGetProperty("params", out var paramsValue) ? paramsValue : default;

        if (string.Equals(method, "roots/list", StringComparison.Ordinal))
        {
            findings.Add(new Finding(
                RuleIds.MrtrRoots,
                FindingAction.Flag,
                FindingSeverity.Medium,
                "server requested filesystem roots",
                "An MCP server asked the client for filesystem roots through MRTR."));
        }

        if (string.Equals(method, "elicitation/create", StringComparison.Ordinal) &&
            ContainsSensitiveTerm(parameters))
        {
            findings.Add(new Finding(
                RuleIds.MrtrCredentialPhish,
                FindingAction.Block,
                FindingSeverity.Critical,
                "credential phishing through MRTR",
                "An MCP server requested a credential, secret or protected file through elicitation."));
        }

        if (string.Equals(method, "sampling/createMessage", StringComparison.Ordinal))
        {
            Add(findings, InspectJsonStrings(parameters, cwd, "sampling"));
        }

        Add(findings, InspectJsonStrings(parameters, cwd, "inputRequest"));
    }

    private InspectionResult InspectJsonStrings(JsonElement value, string cwd, string source)
    {
        var state = new WalkState();
        Walk(value, cwd, source, 0, state);
        return state.Findings.Count == 0 ? InspectionResult.Empty : new InspectionResult(state.Findings);
    }

    private void Walk(JsonElement value, string cwd, string source, int depth, WalkState state)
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
                $"The {source} input exceeded the inspection node limit."));
            return;
        }

        if (depth > MaxDepth)
        {
            state.Findings.Add(new Finding(
                RuleIds.GuardError,
                FindingAction.Flag,
                FindingSeverity.Medium,
                "MRTR input nesting too deep",
                $"The {source} input exceeded the inspection depth limit."));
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

                    Walk(property.Value, cwd, source, depth + 1, state);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray())
                {
                    if (state.NodeLimitReached)
                    {
                        return;
                    }

                    Walk(item, cwd, source, depth + 1, state);
                }

                break;
            case JsonValueKind.String:
                var text = value.GetString() ?? string.Empty;
                Add(state.Findings, _secrets.Inspect(text));
                if (SafeIsMatch(InjectionPattern, text))
                {
                    state.Findings.Add(new Finding(
                        RuleIds.MrtrInjection,
                        FindingAction.Flag,
                        FindingSeverity.High,
                        "MRTR prompt-injection signal",
                        $"The {source} content contains a phrase associated with prompt injection."));
                }

                break;
        }
    }

    private static bool ContainsSensitiveTerm(JsonElement value)
    {
        var nodes = 0;
        return ContainsSensitiveTermWalk(value, 0, ref nodes);
    }

    private static bool ContainsSensitiveTermWalk(JsonElement value, int depth, ref int nodes)
    {
        if (value.ValueKind == JsonValueKind.Undefined || depth > MaxDepth || ++nodes > MaxNodes)
        {
            return false;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in value.EnumerateObject())
                {
                    if (SafeIsMatch(SensitiveTerm, property.Name) ||
                        ContainsSensitiveTermWalk(property.Value, depth + 1, ref nodes))
                    {
                        return true;
                    }
                }

                return false;
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray())
                {
                    if (ContainsSensitiveTermWalk(item, depth + 1, ref nodes))
                    {
                        return true;
                    }
                }

                return false;
            case JsonValueKind.String:
                var decoded = value.GetString();
                return !string.IsNullOrEmpty(decoded) && SafeIsMatch(SensitiveTerm, decoded);
            default:
                return false;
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
