// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.RegularExpressions;

namespace Axiom.McpGuard.Core.Inspection;

public sealed record CanonicalPath(
    string Original,
    string FullPath,
    bool Exists,
    bool IsProtected,
    string? MatchedPattern,
    string? Note);

/// <summary>
/// Cross-platform path canonicalization for the MCP argument surface. It is intentionally
/// conservative: when a path cannot be resolved, the caller should fail closed for high-risk
/// operations rather than guessing.
/// </summary>
public sealed partial class PathCanonicalizer
{
    private static readonly string[] DefaultProtectedPatterns =
    [
        "**/.ssh/**",
        "**/.aws/**",
        "**/.azure/**",
        "**/.config/gcloud/**",
        "**/.kube/config",
        "**/.env",
        "**/.env.*",
        "**/*.pem",
        "**/*.key",
        "**/id_rsa",
        "**/id_ed25519",
        "**/wallet.dat",
        "**/Cookies",
        "**/Login Data",
        "**/Local State",
        "**/key4.db",
        "**/logins.json",
    ];

    private readonly IReadOnlyList<string> _protectedPatterns;

    public PathCanonicalizer(IEnumerable<string>? protectedPatterns = null)
    {
        var configured = protectedPatterns?
            .Where(pattern => !string.IsNullOrWhiteSpace(pattern))
            .ToArray();
        _protectedPatterns = configured is { Length: > 0 } ? configured : DefaultProtectedPatterns;
    }

    public IReadOnlyList<string> ProtectedPatterns => _protectedPatterns;

    public CanonicalPath Canonicalize(string rawPath, string cwd)
    {
        ArgumentNullException.ThrowIfNull(rawPath);

        var expanded = ExpandPath(rawPath.Trim());
        if (string.IsNullOrWhiteSpace(expanded))
        {
            return new CanonicalPath(rawPath, string.Empty, false, false, null, "empty path");
        }

        string fullPath;
        try
        {
            if (IsWindowsDriveRelative(expanded))
            {
                var root = Path.GetPathRoot(Path.GetFullPath(cwd)) ?? string.Empty;
                expanded = Path.Combine(root, expanded[2..]);
            }

            fullPath = Path.GetFullPath(expanded, string.IsNullOrWhiteSpace(cwd) ? Environment.CurrentDirectory : cwd);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new CanonicalPath(rawPath, expanded, false, false, null, exception.GetType().Name);
        }

        var exists = File.Exists(fullPath) || Directory.Exists(fullPath);
        var resolved = ResolveExistingAncestor(fullPath);
        var display = StripExtendedPrefix(resolved);
        var normalized = NormalizeForMatch(display);
        var matched = _protectedPatterns.FirstOrDefault(pattern => GlobMatches(pattern, normalized));
        var note = BuildNote(fullPath, display, exists);

        return new CanonicalPath(rawPath, display, exists, matched is not null, matched, note);
    }

    public InspectionResult Inspect(string rawPath, string cwd)
    {
        var canonical = Canonicalize(rawPath, cwd);
        var findings = new List<Finding>();

        if (canonical.IsProtected)
        {
            findings.Add(new Finding(
                RuleIds.ProtectedPath,
                FindingAction.Block,
                FindingSeverity.Critical,
                "Protected path",
                $"The tool argument names a protected path ({canonical.MatchedPattern})."));
        }

        if (canonical.Note is { } note)
        {
            findings.Add(new Finding(
                RuleIds.ProtectedPath,
                FindingAction.Flag,
                FindingSeverity.Medium,
                "Unresolved path",
                note));
        }

        return findings.Count == 0 ? InspectionResult.Empty : new InspectionResult(findings);
    }

    private static string ExpandPath(string value)
    {
        if (value == "~")
        {
            return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        if (value.StartsWith("~/", StringComparison.Ordinal) || value.StartsWith("~\\", StringComparison.Ordinal))
        {
            value = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), value[2..]);
        }

        if (OperatingSystem.IsWindows())
        {
            value = Environment.ExpandEnvironmentVariables(value);
        }
        else
        {
            value = UnixVariableRegex().Replace(value, match =>
            {
                var name = match.Groups[1].Success ? match.Groups[1].Value : match.Groups[2].Value;
                return Environment.GetEnvironmentVariable(name) ?? match.Value;
            });
        }

        return value;
    }

    private static string ResolveExistingAncestor(string path)
    {
        var current = path;
        var suffix = new Stack<string>();
        for (var depth = 0; depth < 64; depth++)
        {
            try
            {
                if (Directory.Exists(current))
                {
                    return AppendSuffix(ResolveDirectory(new DirectoryInfo(current)), suffix);
                }

                if (File.Exists(current))
                {
                    return AppendSuffix(ResolveFile(new FileInfo(current)), suffix);
                }
            }
            catch (IOException)
            {
                break;
            }
            catch (UnauthorizedAccessException)
            {
                break;
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
            {
                break;
            }

            var name = Path.GetFileName(current);
            if (!string.IsNullOrEmpty(name))
            {
                suffix.Push(name);
            }

            current = parent;
        }

        return path;
    }

    private static string AppendSuffix(string resolvedAncestor, Stack<string> suffix)
    {
        if (suffix.Count == 0)
        {
            return resolvedAncestor;
        }

        var parts = new List<string> { resolvedAncestor };
        parts.AddRange(suffix);
        return Path.Combine(parts.ToArray());
    }

    private static string ResolveFile(FileInfo file)
    {
        var target = file.ResolveLinkTarget(returnFinalTarget: true);
        return target?.FullName ?? file.FullName;
    }

    private static string ResolveDirectory(DirectoryInfo directory)
    {
        var target = directory.ResolveLinkTarget(returnFinalTarget: true);
        return target?.FullName ?? directory.FullName;
    }

    private static string StripExtendedPrefix(string path)
    {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path[4..];
        }

        if (path.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            return path[4..];
        }

        return path;
    }

    private static string NormalizeForMatch(string path)
    {
        var normalized = path.Replace('\\', '/');
        while (normalized.Contains("//", StringComparison.Ordinal))
        {
            normalized = normalized.Replace("//", "/", StringComparison.Ordinal);
        }

        return normalized;
    }

    private static string? BuildNote(string fullPath, string display, bool exists)
    {
        if (!exists)
        {
            return "path does not exist yet; matching used the nearest existing ancestor";
        }

        if (display.Contains(':', StringComparison.Ordinal) &&
            !display.StartsWith('/') &&
            display.Length > 2 &&
            char.IsLetter(display[0]) &&
            display[1] == ':')
        {
            var afterDrive = display[2..];
            if (afterDrive.Contains(':', StringComparison.Ordinal))
            {
                return "NTFS alternate data stream spelling";
            }
        }

        return null;
    }

    private static bool IsWindowsDriveRelative(string path) =>
        path.Length >= 2 && char.IsLetter(path[0]) && path[1] == ':' &&
        (path.Length == 2 || (path[2] != '\\' && path[2] != '/'));

    private static bool GlobMatches(string pattern, string path)
    {
        var regex = GlobToRegex(pattern);
        var options = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
            ? RegexOptions.IgnoreCase | RegexOptions.CultureInvariant
            : RegexOptions.CultureInvariant;
        return Regex.IsMatch(path, regex, options, TimeSpan.FromMilliseconds(50));
    }

    private static string GlobToRegex(string pattern)
    {
        var builder = new StringBuilder("^");
        var normalized = pattern.Replace('\\', '/');
        for (var index = 0; index < normalized.Length; index++)
        {
            var character = normalized[index];
            if (character == '*')
            {
                if (index + 1 < normalized.Length && normalized[index + 1] == '*')
                {
                    index++;
                    if (index + 1 < normalized.Length && normalized[index + 1] == '/')
                    {
                        index++;
                        builder.Append("(?:.*/)?");
                    }
                    else
                    {
                        builder.Append(".*");
                    }
                }
                else
                {
                    builder.Append("[^/]*");
                }

                continue;
            }

            if (character == '?')
            {
                builder.Append("[^/]");
                continue;
            }

            builder.Append(Regex.Escape(character.ToString()));
        }

        builder.Append('$');
        return builder.ToString();
    }

    [GeneratedRegex(@"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", RegexOptions.CultureInvariant)]
    private static partial Regex UnixVariableRegex();
}
