// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Axiom.McpGuard.Core.Audit;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(EvidenceEvent))]
internal sealed partial class EvidenceJsonContext : JsonSerializerContext;

public sealed record EvidenceEvent
{
    public required string TimestampUtc { get; init; }

    public required string Framework { get; init; }

    public required string EventType { get; init; }

    public string Tool { get; init; } = string.Empty;

    public string Decision { get; init; } = string.Empty;

    public string GuardStatus { get; init; } = string.Empty;

    public int DurationMs { get; init; }

    public string ErrorCode { get; init; } = string.Empty;

    public string Session { get; init; } = string.Empty;

    public string Call { get; init; } = string.Empty;

    public string? ServerId { get; init; }

    public string? McpTool { get; init; }

    public string? SchemaHash { get; init; }

    public string? ProtocolEra { get; init; }

    public static EvidenceEvent Create(
        string eventType,
        string tool,
        string decision,
        string guardStatus,
        int durationMs,
        string errorCode = "",
        string session = "",
        string call = "",
        string? serverId = null,
        string? mcpTool = null,
        string? schemaHash = null,
        string? protocolEra = null) =>
        new()
        {
            TimestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            Framework = "mcp-guard",
            EventType = eventType,
            Tool = tool,
            Decision = decision,
            GuardStatus = guardStatus,
            DurationMs = durationMs,
            ErrorCode = errorCode,
            Session = session,
            Call = call,
            ServerId = serverId,
            McpTool = mcpTool,
            SchemaHash = schemaHash,
            ProtocolEra = protocolEra,
        };
}

/// <summary>
/// Append-only JSONL evidence in the same shape as Axiom's agent-evidence.jsonl. It never writes
/// raw arguments; callers pass rule IDs, hashes and redacted summaries only.
/// </summary>
public sealed class EvidenceWriter(string path, long maxBytes = 2_000_000)
{
    private readonly string _path = System.IO.Path.GetFullPath(path);
    private readonly long _maxBytes = maxBytes;
    private readonly object _gate = new();

    public string Path => _path;

    public void Write(EvidenceEvent evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        lock (_gate)
        {
            var directory = System.IO.Path.GetDirectoryName(_path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            RotateIfNeeded();
            var json = JsonSerializer.Serialize(evidence, EvidenceJsonContext.Default.EvidenceEvent);
            File.AppendAllText(_path, json + Environment.NewLine);
        }
    }

    private void RotateIfNeeded()
    {
        if (!File.Exists(_path) || new FileInfo(_path).Length <= _maxBytes)
        {
            return;
        }

        var lines = File.ReadAllLines(_path);
        var keep = lines.Length <= 500 ? lines : lines[^500..];
        File.WriteAllLines(_path, keep);
    }
}
