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

    private static readonly string[] HighRiskTokens =
    [
        "..", ".ssh", ".env", ".aws", ".gnupg", "/etc/", "\\windows\\system32",
        "169.254.169.254", "metadata.google.internal", "credentials", "id_rsa", "id_ed25519",
        "passwd", "shadow", "secret", "token", "rm ", "del ", "powershell", "cmd.exe",
    ];

    public static string Extract(JsonElement arguments, string fallback)
    {
        if (arguments.ValueKind != JsonValueKind.Object)
        {
            return fallback;
        }

        var candidates = new List<(int Priority, string Key, string Value)>();
        Collect(arguments, 0, candidates);
        if (candidates.Count == 0)
        {
            return fallback;
        }

        candidates.Sort(static (left, right) =>
        {
            var priorityCompare = right.Priority.CompareTo(left.Priority);
            if (priorityCompare != 0)
            {
                return priorityCompare;
            }

            var keyCompare = StringComparer.OrdinalIgnoreCase.Compare(left.Key, right.Key);
            return keyCompare != 0 ? keyCompare : StringComparer.Ordinal.Compare(left.Value, right.Value);
        });

        return candidates[0].Value;
    }

    private static void Collect(JsonElement value, int depth, List<(int Priority, string Key, string Value)> candidates)
    {
        if (depth > 16 || candidates.Count >= 64)
        {
            return;
        }

        switch (value.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in value.EnumerateObject())
                {
                    if (candidates.Count >= 64)
                    {
                        return;
                    }

                    if (property.Value.ValueKind == JsonValueKind.String)
                    {
                        var basePriority = GetKeyPriority(property.Name);
                        if (basePriority > 0)
                        {
                            var stringValue = property.Value.GetString();
                            if (!string.IsNullOrWhiteSpace(stringValue))
                            {
                                var priority = basePriority + (IsHighRiskValue(stringValue) ? 100 : 0);
                                candidates.Add((priority, property.Name, stringValue));
                            }
                        }
                    }
                    else
                    {
                        Collect(property.Value, depth + 1, candidates);
                    }
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in value.EnumerateArray())
                {
                    if (candidates.Count >= 64)
                    {
                        return;
                    }

                    Collect(item, depth + 1, candidates);
                }

                break;
        }
    }

    private static int GetKeyPriority(string key)
    {
        if (CommandKeys.Contains(key))
        {
            return 30;
        }

        if (PathKeys.Contains(key))
        {
            return 20;
        }

        if (UrlKeys.Contains(key))
        {
            return 10;
        }

        return 0;
    }

    private static bool IsHighRiskValue(string value)
    {
        foreach (var token in HighRiskTokens)
        {
            if (value.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
