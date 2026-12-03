// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Axiom.McpGuard.Core.JsonRpc;

namespace Axiom.McpGuard.Core.Audit;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(EvidenceChainEntry))]
internal sealed partial class EvidenceChainJsonContext : JsonSerializerContext;

public sealed record EvidenceChainEntry
{
    public required string TimestampUtc { get; init; }

    public required string EventSha256 { get; init; }

    public required string PrevHash { get; init; }

    public required string EntryHash { get; init; }
}

public sealed record ChainVerificationResult(bool Valid, int Entries, string? Error);

/// <summary>
/// Local key storage for the evidence HMAC chain. On Windows the file inherits the user's ACL; on
/// Unix it is created 0600. A same-user attacker can still read it, so this is detection, not a
/// hardware-backed guarantee.
/// </summary>
public static class EvidenceKeyStore
{
    public const int KeyBytes = 32;

    public static byte[] LoadOrCreate(string path)
    {
        var full = Path.GetFullPath(path);
        if (File.Exists(full))
        {
            var existing = File.ReadAllBytes(full);
            if (existing.Length != KeyBytes)
            {
                throw new InvalidOperationException($"Evidence key must be {KeyBytes} bytes: {full}");
            }

            return existing;
        }

        var directory = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var key = RandomNumberGenerator.GetBytes(KeyBytes);
        var temporary = full + ".tmp";
        File.WriteAllBytes(temporary, key);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        File.Move(temporary, full, overwrite: false);
        return key;
    }
}

public static class EvidenceChain
{
    public const string Genesis = "genesis";

    public static string Compute(byte[] key, string previousHash, string eventSha256)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var hmac = new HMACSHA256(key);
        var bytes = Encoding.UTF8.GetBytes(previousHash + "\n" + eventSha256);
        return Convert.ToHexStringLower(hmac.ComputeHash(bytes));
    }

    public static string HashEvent(string eventJson) => Hashing.Sha256Hex(eventJson);

    public static string LoadLastHash(string chainPath)
    {
        if (!File.Exists(chainPath))
        {
            return Genesis;
        }

        var last = File.ReadLines(chainPath).LastOrDefault(line => !string.IsNullOrWhiteSpace(line));
        if (last is null)
        {
            return Genesis;
        }

        try
        {
            using var document = JsonDocument.Parse(last);
            return document.RootElement.TryGetProperty("entryHash", out var entryHash) &&
                   entryHash.ValueKind == JsonValueKind.String
                ? entryHash.GetString() ?? Genesis
                : Genesis;
        }
        catch (JsonException)
        {
            return Genesis;
        }
    }

    public static ChainVerificationResult Verify(string evidencePath, string chainPath, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!File.Exists(evidencePath))
        {
            return new ChainVerificationResult(false, 0, $"evidence file not found: {evidencePath}");
        }

        if (!File.Exists(chainPath))
        {
            return new ChainVerificationResult(false, 0, $"chain file not found: {chainPath}");
        }

        var evidence = File.ReadAllLines(evidencePath);
        var chain = File.ReadAllLines(chainPath);
        if (evidence.Length != chain.Length)
        {
            return new ChainVerificationResult(
                false,
                0,
                $"line count mismatch: evidence={evidence.Length}, chain={chain.Length}");
        }

        var previous = Genesis;
        for (var index = 0; index < chain.Length; index++)
        {
            var eventHash = HashEvent(evidence[index]);
            EvidenceChainEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize(chain[index], EvidenceChainJsonContext.Default.EvidenceChainEntry);
            }
            catch (JsonException)
            {
                return new ChainVerificationResult(false, index, $"chain line {index + 1} is malformed");
            }

            if (entry is null)
            {
                return new ChainVerificationResult(false, index, $"chain line {index + 1} is empty");
            }

            if (!string.Equals(entry.EventSha256, eventHash, StringComparison.Ordinal))
            {
                return new ChainVerificationResult(false, index, $"evidence hash mismatch at line {index + 1}");
            }

            if (!string.Equals(entry.PrevHash, previous, StringComparison.Ordinal))
            {
                return new ChainVerificationResult(false, index, $"chain link mismatch at line {index + 1}");
            }

            var expected = Compute(key, previous, eventHash);
            if (!string.Equals(entry.EntryHash, expected, StringComparison.Ordinal))
            {
                return new ChainVerificationResult(false, index, $"HMAC mismatch at line {index + 1}");
            }

            previous = entry.EntryHash;
        }

        return new ChainVerificationResult(true, chain.Length, null);
    }
}
