// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;

namespace Axiom.McpGuard.Core.Inspection;

/// <summary>
/// Walks an MCP tool-call argument object with bounded depth/size and applies path, secret,
/// shell and network checks. It is deliberately tool-agnostic: key names guide the check, but
/// every string is still scanned for secrets and metadata endpoints.
/// </summary>
public sealed class ArgumentInspector(
    PathCanonicalizer? paths = null,
    SecretDetector? secrets = null,
    ShellRiskDetector? shell = null)
{
    private const int MaxDepth = 32;
    private const int MaxNodes = 100_000;

    private static readonly HashSet<string> PathKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "path", "file", "filepath", "filename", "paths", "files", "dir", "directory", "cwd",
        "target", "source", "destination", "dest", "output", "input", "workspace", "root",
    };

    private static readonly HashSet<string> CommandKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "command", "cmd", "script", "shell", "commandline", "command_line", "powershell",
    };

    private static readonly HashSet<string> UrlKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "url", "uri", "endpoint", "host", "domain", "baseurl", "base_url",
    };

    private static readonly HashSet<string> ContentKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "content", "text", "body", "data", "patch", "diff", "new_string", "old_string",
    };

    private readonly PathCanonicalizer _paths = paths ?? new PathCanonicalizer();
    private readonly SecretDetector _secrets = secrets ?? new SecretDetector();
    private readonly ShellRiskDetector _shell = shell ?? new ShellRiskDetector();

    public InspectionResult Inspect(JsonElement arguments, string cwd)
    {
        var state = new WalkState();
        Walk(arguments, cwd, parentKey: null, depth: 0, state);
        return state.Findings.Count == 0
            ? InspectionResult.Empty
            : new InspectionResult(state.Findings
                .GroupBy(finding => (finding.RuleId, finding.Detail))
                .Select(group => group.First())
                .ToArray());
    }

    private void Walk(JsonElement value, string cwd, string? parentKey, int depth, WalkState state)
    {
        if (++state.Nodes > MaxNodes)
        {
            state.Add(new Finding(
                RuleIds.GuardError,
                FindingAction.Block,
                FindingSeverity.High,
                "argument graph too large",
                "The tool arguments exceeded the inspection node limit."));
            return;
        }

        if (depth > MaxDepth)
        {
            state.Add(new Finding(
                RuleIds.GuardError,
                FindingAction.Block,
                FindingSeverity.High,
                "argument nesting too deep",
                "The tool arguments exceeded the inspection depth limit."));
            return;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in value.EnumerateObject())
                {
                    Walk(property.Value, cwd, property.Name, depth + 1, state);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray())
                {
                    Walk(item, cwd, parentKey, depth + 1, state);
                }

                break;
            case JsonValueKind.String:
                InspectString(value.GetString() ?? string.Empty, cwd, parentKey, state);
                break;
        }
    }

    private void InspectString(string value, string cwd, string? key, WalkState state)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var normalizedKey = key ?? string.Empty;
        if (PathKeys.Contains(normalizedKey))
        {
            Add(state, _paths.Inspect(value, cwd));
        }

        if (CommandKeys.Contains(normalizedKey))
        {
            Add(state, _shell.Inspect(value));
            Add(state, _secrets.Inspect(value));
        }

        if (UrlKeys.Contains(normalizedKey))
        {
            if (ShellRiskDetector.ContainsMetadataEndpoint(value))
            {
                state.Add(new Finding(
                    RuleIds.MetadataEndpoint,
                    FindingAction.Block,
                    FindingSeverity.Critical,
                    "cloud metadata endpoint",
                    "The tool argument names a cloud metadata endpoint."));
            }

            Add(state, _secrets.Inspect(value));
        }

        if (ContentKeys.Contains(normalizedKey))
        {
            Add(state, _secrets.Inspect(value));
        }

        // Always scan every string for secrets and metadata endpoints, even when the key is not
        // recognised. A malicious server can choose any key name.
        Add(state, _secrets.Inspect(value));
        if (ShellRiskDetector.ContainsMetadataEndpoint(value))
        {
            state.Add(new Finding(
                RuleIds.MetadataEndpoint,
                FindingAction.Block,
                FindingSeverity.Critical,
                "cloud metadata endpoint",
                "The tool argument names a cloud metadata endpoint."));
        }
    }

    private static void Add(WalkState state, InspectionResult result)
    {
        foreach (var finding in result.Findings)
        {
            state.Add(finding);
        }
    }

    private sealed class WalkState
    {
        public int Nodes { get; set; }

        public List<Finding> Findings { get; } = [];

        public void Add(Finding finding) => Findings.Add(finding);
    }
}
