// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Diagnostics;

public sealed record ConfigCheckResult(
    bool Exists,
    bool Readable,
    bool ContainsExpected,
    long Length,
    string Detail);

/// <summary>
/// Advisory check that an MCP client configuration still references the guard. It is intentionally
/// host-agnostic: the caller supplies the expected wrapper text.
/// </summary>
public static class ConfigInspector
{
    public const int DefaultMaxBytes = 4 * 1024 * 1024;

    public static ConfigCheckResult Inspect(
        string path,
        string expected,
        int maxBytes = DefaultMaxBytes)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(expected);

        var full = Path.GetFullPath(path);
        if (!File.Exists(full))
        {
            return new ConfigCheckResult(false, false, false, 0, $"not found: {full}");
        }

        try
        {
            var info = new FileInfo(full);
            if (info.Length > maxBytes)
            {
                return new ConfigCheckResult(
                    true,
                    false,
                    false,
                    info.Length,
                    $"too large to check: {info.Length} bytes (max {maxBytes})");
            }

            var text = File.ReadAllText(full);
            var contains = text.Contains(expected, StringComparison.OrdinalIgnoreCase);
            return new ConfigCheckResult(
                true,
                true,
                contains,
                info.Length,
                contains
                    ? $"wrapper '{expected}' present"
                    : $"wrapper '{expected}' not found; the MCP config may bypass the guard");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new ConfigCheckResult(
                true,
                false,
                false,
                new FileInfo(full).Length,
                $"not readable: {exception.Message}");
        }
    }
}
