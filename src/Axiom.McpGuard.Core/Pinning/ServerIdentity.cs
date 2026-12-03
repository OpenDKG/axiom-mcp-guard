// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using Axiom.McpGuard.Core.JsonRpc;

namespace Axiom.McpGuard.Core.Pinning;

public sealed record ToolDefinition(string Name, string DefinitionSha256);

public sealed record ToolPin(
    string Name,
    string DefinitionSha256,
    DateTimeOffset ApprovedAt,
    string ApprovedBy);

public sealed record ServerIdentity(
    string ServerId,
    string ExecutablePath,
    string ExecutableSha256,
    string ArgsSha256,
    string Cwd,
    string[] EnvKeys,
    string ProtocolEra);

public sealed record ServerPin(
    ServerIdentity Identity,
    List<ToolPin> Tools,
    List<ToolPin>? PendingTools = null);

public sealed record PinFile(
    int SchemaVersion,
    ServerPin Server);

public sealed record PinEvaluation(
    bool ServerIdentityChanged,
    IReadOnlyList<string> UnapprovedTools,
    IReadOnlyList<string> ApprovedTools,
    string Reason)
{
    public bool HasUnapproved => UnapprovedTools.Count > 0;
}

public static class ToolDefinitionHasher
{
    public static ToolDefinition HashTool(JsonElement tool)
    {
        var name = tool.ValueKind == JsonValueKind.Object &&
                   tool.TryGetProperty("name", out var nameValue) &&
                   nameValue.ValueKind == JsonValueKind.String
            ? nameValue.GetString() ?? string.Empty
            : string.Empty;
        var canonical = JsonCanonicalizer.Canonicalize(tool);
        return new ToolDefinition(name, Hashing.Sha256Hex(canonical));
    }

    public static IReadOnlyList<ToolDefinition> HashTools(JsonElement tools)
    {
        if (tools.ValueKind != JsonValueKind.Array)
        {
            return Array.Empty<ToolDefinition>();
        }

        return tools.EnumerateArray()
            .Where(tool => tool.ValueKind == JsonValueKind.Object)
            .Select(HashTool)
            .Where(tool => !string.IsNullOrWhiteSpace(tool.Name))
            .OrderBy(tool => tool.Name, StringComparer.Ordinal)
            .ToArray();
    }

    public static HashSet<string> FindDuplicateNames(IReadOnlyList<ToolDefinition> tools)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var duplicates = new HashSet<string>(StringComparer.Ordinal);
        foreach (var tool in tools)
        {
            if (!seen.Add(tool.Name))
            {
                duplicates.Add(tool.Name);
            }
        }

        return duplicates;
    }

    public static string HashArguments(JsonElement arguments) =>
        Hashing.Sha256Hex(JsonCanonicalizer.Canonicalize(arguments));

    public static string HashArgs(IReadOnlyList<string> args) =>
        Hashing.Sha256Hex(string.Join("\u001f", args));
}

public static class ServerIdentityFactory
{
    public static ServerIdentity Create(
        string serverId,
        string executablePath,
        IReadOnlyList<string> arguments,
        string cwd,
        IEnumerable<string> environmentKeys,
        string protocolEra)
    {
        var executableSha = File.Exists(executablePath)
            ? Hashing.Sha256File(executablePath)
            : Hashing.Sha256Hex(executablePath);
        var argsSha = ToolDefinitionHasher.HashArgs(arguments);

        return new ServerIdentity(
            serverId,
            executablePath,
            executableSha,
            argsSha,
            Path.GetFullPath(cwd),
            environmentKeys.OrderBy(key => key, StringComparer.Ordinal).ToArray(),
            protocolEra);
    }
}
