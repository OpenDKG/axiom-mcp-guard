// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Axiom.McpGuard.Core.Pinning;

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(PinFile))]
internal sealed partial class PinJsonContext : JsonSerializerContext;

/// <summary>
/// Persists approved server identity and full tool-definition hashes. In the Axiom integration this
/// store moves behind the service; the file implementation is the Phase 0 reference.
/// </summary>
public sealed class PinStore(string path)
{
    private readonly string _path = System.IO.Path.GetFullPath(path);
    private readonly object _gate = new();

    public string Path => _path;

    public PinFile? Load()
    {
        lock (_gate)
        {
            return LoadUnlocked();
        }
    }

    public void Save(PinFile file)
    {
        ArgumentNullException.ThrowIfNull(file);
        lock (_gate)
        {
            SaveUnlocked(file);
        }
    }

    public PinEvaluation EvaluateAndUpdate(
        ServerIdentity identity,
        IReadOnlyList<ToolDefinition> tools,
        bool approveAll)
    {
        lock (_gate)
        {
            var duplicateNames = ToolDefinitionHasher.FindDuplicateNames(tools);
            var uniqueTools = tools
                .Where(tool => !duplicateNames.Contains(tool.Name))
                .ToList();

            var existing = LoadUnlocked();
            if (existing is null)
            {
                var pins = approveAll
                    ? uniqueTools
                        .Select(tool => new ToolPin(tool.Name, tool.DefinitionSha256, DateTimeOffset.UtcNow, "trust-on-first-use"))
                        .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                        .ToList()
                    : [];
                var initialPending = approveAll
                    ? []
                    : uniqueTools
                        .Select(tool => new ToolPin(tool.Name, tool.DefinitionSha256, DateTimeOffset.UtcNow, "observed"))
                        .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                        .ToList();
                SaveUnlocked(new PinFile(2, new ServerPin(identity, pins, initialPending)));

                var initialApproved = approveAll
                    ? uniqueTools.Select(tool => tool.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray()
                    : Array.Empty<string>();
                var initialUnapproved = (approveAll
                        ? duplicateNames
                        : uniqueTools.Select(tool => tool.Name).Concat(duplicateNames))
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(name => name, StringComparer.Ordinal)
                    .ToArray();
                var reason = duplicateNames.Count > 0
                    ? "duplicate tool definitions detected"
                    : "pin file created";
                return new PinEvaluation(false, initialUnapproved, initialApproved, reason);
            }

            var serverChanged = !IdentityEquals(existing.Server.Identity, identity);
            if (serverChanged)
            {
                return new PinEvaluation(
                    true,
                    tools.Select(tool => tool.Name).Distinct(StringComparer.Ordinal).OrderBy(name => name, StringComparer.Ordinal).ToArray(),
                    Array.Empty<string>(),
                    "server executable, arguments, working directory or environment keys changed");
            }

            var approvedPins = existing.Server.Tools
                .GroupBy(pin => pin.Name, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.Last(), StringComparer.Ordinal);
            var pendingPins = (existing.Server.PendingTools ?? [])
                .GroupBy(pin => pin.Name, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.Last(), StringComparer.Ordinal);
            var unapproved = new List<string>();
            var approved = new List<string>();
            var pendingChanged = false;

            foreach (var duplicate in duplicateNames.OrderBy(name => name, StringComparer.Ordinal))
            {
                unapproved.Add(duplicate);
            }

            foreach (var tool in uniqueTools)
            {
                if (approvedPins.TryGetValue(tool.Name, out var pin) &&
                    string.Equals(pin.DefinitionSha256, tool.DefinitionSha256, StringComparison.Ordinal))
                {
                    approved.Add(tool.Name);
                    if (pendingPins.Remove(tool.Name))
                    {
                        pendingChanged = true;
                    }

                    continue;
                }

                unapproved.Add(tool.Name);
                pendingPins[tool.Name] = new ToolPin(
                    tool.Name,
                    tool.DefinitionSha256,
                    DateTimeOffset.UtcNow,
                    "observed");
                pendingChanged = true;
            }

            if (pendingChanged)
            {
                SaveUnlocked(new PinFile(2, new ServerPin(
                    identity,
                    approvedPins.Values.OrderBy(pin => pin.Name, StringComparer.Ordinal).ToList(),
                    pendingPins.Values.OrderBy(pin => pin.Name, StringComparer.Ordinal).ToList())));
            }

            var finalUnapproved = unapproved.Distinct(StringComparer.Ordinal).OrderBy(name => name, StringComparer.Ordinal).ToArray();
            var finalApproved = approved.Distinct(StringComparer.Ordinal).OrderBy(name => name, StringComparer.Ordinal).ToArray();
            var finalReason = duplicateNames.Count > 0
                ? "duplicate tool definitions detected"
                : finalUnapproved.Length == 0
                    ? "all tools approved"
                    : "new or changed tools require approval";
            return new PinEvaluation(false, finalUnapproved, finalApproved, finalReason);
        }
    }

    public bool IsApproved(string toolName, string definitionSha256)
    {
        lock (_gate)
        {
            var existing = LoadUnlocked();
            return existing?.Server.Tools.Any(pin =>
                string.Equals(pin.Name, toolName, StringComparison.Ordinal) &&
                string.Equals(pin.DefinitionSha256, definitionSha256, StringComparison.Ordinal)) == true;
        }
    }

    public void ApproveTool(string toolName, string definitionSha256, string approvedBy = "user")
    {
        lock (_gate)
        {
            var existing = LoadUnlocked()
                ?? throw new InvalidOperationException("No pin file exists.");
            var tools = existing.Server.Tools
                .Where(pin => !string.Equals(pin.Name, toolName, StringComparison.Ordinal))
                .Append(new ToolPin(toolName, definitionSha256, DateTimeOffset.UtcNow, approvedBy))
                .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                .ToList();
            var pending = (existing.Server.PendingTools ?? [])
                .Where(pin => !string.Equals(pin.Name, toolName, StringComparison.Ordinal))
                .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                .ToList();
            SaveUnlocked(new PinFile(2, new ServerPin(existing.Server.Identity, tools, pending)));
        }
    }

    public IReadOnlyList<ToolPin> ListPending()
    {
        lock (_gate)
        {
            return LoadUnlocked()?.Server.PendingTools?.ToArray() ?? [];
        }
    }

    public ToolPin ApprovePending(string toolName, string approvedBy = "user")
    {
        lock (_gate)
        {
            var existing = LoadUnlocked()
                ?? throw new InvalidOperationException("No pin file exists.");
            var pending = existing.Server.PendingTools ?? [];
            var candidate = pending.FirstOrDefault(pin => string.Equals(pin.Name, toolName, StringComparison.Ordinal))
                ?? throw new InvalidOperationException($"No pending tool named '{toolName}'.");
            var tools = existing.Server.Tools
                .Where(pin => !string.Equals(pin.Name, toolName, StringComparison.Ordinal))
                .Append(candidate with { ApprovedAt = DateTimeOffset.UtcNow, ApprovedBy = approvedBy })
                .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                .ToList();
            var remaining = pending
                .Where(pin => !string.Equals(pin.Name, toolName, StringComparison.Ordinal))
                .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                .ToList();
            SaveUnlocked(new PinFile(2, new ServerPin(existing.Server.Identity, tools, remaining)));
            return candidate with { ApprovedAt = DateTimeOffset.UtcNow, ApprovedBy = approvedBy };
        }
    }

    public bool RejectPending(string toolName)
    {
        lock (_gate)
        {
            var existing = LoadUnlocked();
            if (existing is null)
            {
                return false;
            }

            var pending = existing.Server.PendingTools ?? [];
            var remaining = pending
                .Where(pin => !string.Equals(pin.Name, toolName, StringComparison.Ordinal))
                .OrderBy(pin => pin.Name, StringComparer.Ordinal)
                .ToList();
            if (remaining.Count == pending.Count)
            {
                return false;
            }

            SaveUnlocked(new PinFile(2, new ServerPin(existing.Server.Identity, existing.Server.Tools, remaining)));
            return true;
        }
    }

    private PinFile? LoadUnlocked()
    {
        if (!File.Exists(_path))
        {
            return null;
        }

        var json = File.ReadAllText(_path);
        var parsed = JsonSerializer.Deserialize(json, PinJsonContext.Default.PinFile);
        if (parsed?.Server?.Identity is null || parsed.Server.Tools is null)
        {
            throw new InvalidDataException($"Pin file '{_path}' is corrupted or incomplete.");
        }

        return parsed;
    }

    private void SaveUnlocked(PinFile file)
    {
        var directory = System.IO.Path.GetDirectoryName(_path);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var json = JsonSerializer.Serialize(file, PinJsonContext.Default.PinFile);
        var temporary = $"{_path}.tmp.{Environment.ProcessId}.{Guid.NewGuid():N}";
        File.WriteAllText(temporary, json);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.Move(temporary, _path, overwrite: true);
    }

    private static bool IdentityEquals(ServerIdentity left, ServerIdentity right) =>
        string.Equals(left.ServerId, right.ServerId, StringComparison.Ordinal) &&
        string.Equals(left.ExecutablePath, right.ExecutablePath, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(left.ExecutableSha256, right.ExecutableSha256, StringComparison.Ordinal) &&
        string.Equals(left.ArgsSha256, right.ArgsSha256, StringComparison.Ordinal) &&
        string.Equals(left.Cwd, right.Cwd, StringComparison.OrdinalIgnoreCase) &&
        left.EnvKeys.SequenceEqual(right.EnvKeys, StringComparer.Ordinal) &&
        string.Equals(left.ProtocolEra, right.ProtocolEra, StringComparison.Ordinal);
}
