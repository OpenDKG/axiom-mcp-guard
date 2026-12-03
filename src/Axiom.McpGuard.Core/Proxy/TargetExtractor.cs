// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;

namespace Axiom.McpGuard.Core.Proxy;

/// <summary>
/// Picks a bounded, human-meaningful target from an MCP tool-call argument object for the Axiom
/// enforcement request. The full argument inspection still happens separately.
/// </summary>
public static class TargetExtractor
{
    private static readonly HashSet<string> PathKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "path", "file", "filepath", "filename", "target", "source", "destination", "dest",
    };

    private static readonly HashSet<string> CommandKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "command", "cmd", "script", "shell", "commandline", "command_line",
    };

    private static readonly HashSet<string> UrlKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "url", "uri", "endpoint", "host", "domain",
    };

    public static string Extract(JsonElement arguments, string fallback)
    {
        if (arguments.ValueKind != JsonValueKind.Object)
        {
            return fallback;
        }

        var target = Find(arguments, 0);
        return string.IsNullOrWhiteSpace(target) ? fallback : target;
    }

    private static string? Find(JsonElement value, int depth)
    {
        if (depth > 16)
        {
            return null;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in value.EnumerateObject())
                {
                    if (property.Value.ValueKind == JsonValueKind.String &&
                        (PathKeys.Contains(property.Name) || CommandKeys.Contains(property.Name) || UrlKeys.Contains(property.Name)))
                    {
                        var stringValue = property.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(stringValue))
                        {
                            return stringValue;
                        }
                    }
                }

                foreach (var property in value.EnumerateObject())
                {
                    var nested = Find(property.Value, depth + 1);
                    if (!string.IsNullOrWhiteSpace(nested))
                    {
                        return nested;
                    }
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray())
                {
                    var nested = Find(item, depth + 1);
                    if (!string.IsNullOrWhiteSpace(nested))
                    {
                        return nested;
                    }
                }

                break;
        }

        return null;
    }
}
