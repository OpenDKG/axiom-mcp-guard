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
public sealed class EvidenceWriter
{
    private readonly string _path;
    private readonly string? _chainPath;
    private readonly byte[]? _hmacKey;
    private readonly long _maxBytes;
    private readonly object _gate = new();
    private string _lastHash;

    public EvidenceWriter(string path, long maxBytes = 2_000_000)
        : this(path, chainPath: null, hmacKey: null, maxBytes)
    {
    }

    public EvidenceWriter(string path, string? chainPath, byte[]? hmacKey, long maxBytes = 2_000_000)
    {
        _path = System.IO.Path.GetFullPath(path);
        _chainPath = string.IsNullOrWhiteSpace(chainPath) ? null : System.IO.Path.GetFullPath(chainPath);
        _hmacKey = hmacKey;
        _maxBytes = maxBytes;
        if (_chainPath is not null && _hmacKey is null)
        {
            throw new ArgumentException("A chain path requires an HMAC key.", nameof(hmacKey));
        }

        _lastHash = _chainPath is null ? EvidenceChain.Genesis : EvidenceChain.LoadLastHash(_chainPath);
    }

    public string Path => _path;

    public string? ChainPath => _chainPath;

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
            EnsureOwnerOnly(_path);

            if (_chainPath is null || _hmacKey is null)
            {
                return;
            }

            var chainDirectory = System.IO.Path.GetDirectoryName(_chainPath);
            if (!string.IsNullOrWhiteSpace(chainDirectory))
            {
                Directory.CreateDirectory(chainDirectory);
            }

            var eventHash = EvidenceChain.HashEvent(json);
            var entry = new EvidenceChainEntry
            {
                TimestampUtc = evidence.TimestampUtc,
                EventSha256 = eventHash,
                PrevHash = _lastHash,
                EntryHash = EvidenceChain.Compute(_hmacKey, _lastHash, eventHash),
            };
            var chainJson = JsonSerializer.Serialize(entry, EvidenceChainJsonContext.Default.EvidenceChainEntry);
            File.AppendAllText(_chainPath, chainJson + Environment.NewLine);
            EnsureOwnerOnly(_chainPath);
            _lastHash = entry.EntryHash;
        }
    }

    private static void EnsureOwnerOnly(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The file was written; a later permission sweep can tighten it.
        }
    }

    private void RotateIfNeeded()
    {
        // Rotation would break the one-to-one evidence/chain pairing; keep the file when the chain
        // is enabled and let an external retention job archive both files together.
        if (_chainPath is not null)
        {
            return;
        }

        if (!File.Exists(_path) || new FileInfo(_path).Length <= _maxBytes)
        {
            return;
        }

        var lines = File.ReadAllLines(_path);
        var keep = lines.Length <= 500 ? lines : lines[^500..];
        File.WriteAllLines(_path, keep);
    }
}
