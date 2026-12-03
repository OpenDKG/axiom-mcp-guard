// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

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
    private const uint FileShareRead = 0x00000001;
    private const uint FileShareWrite = 0x00000002;
    private const uint FileShareDelete = 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileNameNormalized = 0x0;

    private static readonly TimeSpan GlobMatchTimeout = TimeSpan.FromMilliseconds(50);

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

    private static readonly (string Pattern, Regex Regex)[] DefaultCompiledPatterns =
        CompilePatterns(DefaultProtectedPatterns);

    private readonly IReadOnlyList<string> _protectedPatterns;
    private readonly (string Pattern, Regex Regex)[] _compiledPatterns;

    public PathCanonicalizer(IEnumerable<string>? protectedPatterns = null)
    {
        var configured = protectedPatterns?
            .Where(pattern => !string.IsNullOrWhiteSpace(pattern))
            .ToArray();
        if (configured is { Length: > 0 })
        {
            _protectedPatterns = configured;
            _compiledPatterns = CompilePatterns(configured);
        }
        else
        {
            _protectedPatterns = DefaultProtectedPatterns;
            _compiledPatterns = DefaultCompiledPatterns;
        }
    }

    public IReadOnlyList<string> ProtectedPatterns => _protectedPatterns;

    public CanonicalPath Canonicalize(string rawPath, string cwd)
    {
        ArgumentNullException.ThrowIfNull(rawPath);

        var decoded = TryDecodeFileUri(rawPath.Trim());
        var expanded = ExpandPath(decoded);
        if (string.IsNullOrWhiteSpace(expanded))
        {
            return new CanonicalPath(rawPath, string.Empty, false, false, null, "empty path");
        }

        expanded = StripExtendedPrefix(expanded);

        string fullPath;
        try
        {
            var baseCwd = string.IsNullOrWhiteSpace(cwd) ? Environment.CurrentDirectory : cwd;
            if (IsWindowsDriveRelative(expanded))
            {
                var root = Path.GetPathRoot(Path.GetFullPath(baseCwd)) ?? string.Empty;
                expanded = Path.Combine(root, expanded[2..]);
            }

            fullPath = Path.GetFullPath(expanded, baseCwd);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new CanonicalPath(rawPath, expanded, false, false, null, exception.GetType().Name);
        }

        var basePath = StripNtfsAds(fullPath, out var hasAds);
        var exists = File.Exists(basePath) || Directory.Exists(basePath);
        var resolved = ResolveExistingAncestor(basePath);
        var display = StripExtendedPrefix(resolved);
        if (display.Contains("..", StringComparison.Ordinal))
        {
            try
            {
                display = Path.GetFullPath(display);
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                // Keep best-effort normalized path if re-normalization fails.
            }
        }

        display = StripNtfsAds(display, out var resolvedHasAds);
        hasAds |= resolvedHasAds;

        var normalized = NormalizeForMatch(display);
        string? matched = null;
        foreach (var (pattern, regex) in _compiledPatterns)
        {
            if (GlobMatches(regex, normalized))
            {
                matched = pattern;
                break;
            }
        }

        var note = hasAds ? "NTFS alternate data stream spelling" : null;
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

    private static string TryDecodeFileUri(string value)
    {
        if (!value.StartsWith("file://", StringComparison.OrdinalIgnoreCase))
        {
            return value;
        }

        if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.IsFile)
        {
            return uri.LocalPath;
        }

        var remainder = value["file://".Length..];
        if (remainder.StartsWith("localhost/", StringComparison.OrdinalIgnoreCase))
        {
            remainder = remainder["localhost".Length..];
        }

        var unescaped = Uri.UnescapeDataString(remainder);
        if (OperatingSystem.IsWindows() &&
            unescaped.Length >= 3 &&
            unescaped[0] == '/' &&
            char.IsLetter(unescaped[1]) &&
            unescaped[2] == ':')
        {
            return unescaped[1..];
        }

        return unescaped;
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
                    if (OperatingSystem.IsWindows() && TryGetWindowsFinalPath(current) is { } finalDirectory)
                    {
                        return AppendSuffix(finalDirectory, suffix);
                    }

                    return AppendSuffix(ResolveDirectory(new DirectoryInfo(current)), suffix);
                }

                if (File.Exists(current))
                {
                    if (OperatingSystem.IsWindows() && TryGetWindowsFinalPath(current) is { } finalFile)
                    {
                        return AppendSuffix(finalFile, suffix);
                    }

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

    private static string? TryGetWindowsFinalPath(string path)
    {
        using var handle = CreateFileW(
            path,
            0,
            FileShareRead | FileShareWrite | FileShareDelete,
            nint.Zero,
            OpenExisting,
            FileFlagBackupSemantics,
            nint.Zero);
        if (handle.IsInvalid)
        {
            return null;
        }

        var buffer = new char[512];
        var length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, FileNameNormalized);
        if (length == 0)
        {
            return null;
        }

        if (length >= buffer.Length)
        {
            buffer = new char[length + 1];
            length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Length, FileNameNormalized);
            if (length == 0 || length >= buffer.Length)
            {
                return null;
            }
        }

        return new string(buffer, 0, (int)length);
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
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            return @"\\" + path[8..];
        }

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

    private static string StripNtfsAds(string path, out bool hasAds)
    {
        hasAds = false;
        if (string.IsNullOrEmpty(path))
        {
            return path;
        }

        if (path.Length > 2 && char.IsLetter(path[0]) && path[1] == ':')
        {
            var colonIndex = path.IndexOf(':', 2);
            if (colonIndex >= 0)
            {
                hasAds = true;
                return path[..colonIndex];
            }

            return path;
        }

        if (OperatingSystem.IsWindows())
        {
            var colonIndex = path.IndexOf(':');
            if (colonIndex >= 0)
            {
                hasAds = true;
                return path[..colonIndex];
            }

            return path;
        }

        var doubleColonIndex = path.IndexOf("::", StringComparison.Ordinal);
        if (doubleColonIndex >= 0)
        {
            hasAds = true;
            return path[..doubleColonIndex];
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

        if (OperatingSystem.IsWindows())
        {
            var segments = normalized.Split('/');
            for (var index = 0; index < segments.Length; index++)
            {
                var segment = segments[index];
                if (segment.Length > 0 && segment is not "." and not "..")
                {
                    segments[index] = segment.TrimEnd('.', ' ');
                }
            }

            normalized = string.Join('/', segments);
        }

        return normalized;
    }

    private static bool IsWindowsDriveRelative(string path) =>
        path.Length >= 2 && char.IsLetter(path[0]) && path[1] == ':' &&
        (path.Length == 2 || (path[2] != '\\' && path[2] != '/'));

    private static (string Pattern, Regex Regex)[] CompilePatterns(IEnumerable<string> patterns)
    {
        var options = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
            ? RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled
            : RegexOptions.CultureInvariant | RegexOptions.Compiled;

        return patterns
            .Select(pattern => (pattern, new Regex(GlobToRegex(pattern), options, GlobMatchTimeout)))
            .ToArray();
    }

    private static bool GlobMatches(Regex regex, string path)
    {
        try
        {
            return regex.IsMatch(path);
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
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

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        nint lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        nint hTemplateFile);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(
        SafeFileHandle hFile,
        [Out] char[] lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [GeneratedRegex(@"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", RegexOptions.CultureInvariant)]
    private static partial Regex UnixVariableRegex();
}
