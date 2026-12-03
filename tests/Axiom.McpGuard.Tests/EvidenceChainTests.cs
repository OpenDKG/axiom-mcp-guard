// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Audit;

namespace Axiom.McpGuard.Tests;

public sealed class EvidenceChainTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-evidence", Guid.NewGuid().ToString("N"));

    [Fact]
    public void ValidChainVerifies()
    {
        var (evidence, chain, key) = WriteThree();

        var result = EvidenceChain.Verify(evidence, chain, key);

        Assert.True(result.Valid, result.Error);
        Assert.Equal(3, result.Entries);
    }

    [Fact]
    public void TamperedEvidenceFails()
    {
        var (evidence, chain, key) = WriteThree();
        var lines = File.ReadAllLines(evidence);
        lines[1] = lines[1].Replace("allowed", "blocked", StringComparison.Ordinal);
        File.WriteAllLines(evidence, lines);

        var result = EvidenceChain.Verify(evidence, chain, key);

        Assert.False(result.Valid);
        Assert.Contains("hash mismatch", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TamperedChainFails()
    {
        var (evidence, chain, key) = WriteThree();
        var lines = File.ReadAllLines(chain);
        lines[2] = lines[2].Replace("\"entryHash\":\"", "\"entryHash\":\"0", StringComparison.Ordinal);
        File.WriteAllLines(chain, lines);

        var result = EvidenceChain.Verify(evidence, chain, key);

        Assert.False(result.Valid);
        Assert.Contains("HMAC mismatch", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    private (string Evidence, string Chain, byte[] Key) WriteThree()
    {
        Directory.CreateDirectory(_root);
        var evidence = Path.Combine(_root, "evidence.jsonl");
        var chain = Path.Combine(_root, "evidence.chain.jsonl");
        var key = new byte[32];
        for (var index = 0; index < key.Length; index++)
        {
            key[index] = (byte)(index + 1);
        }

        var writer = new EvidenceWriter(evidence, chain, key);
        for (var index = 0; index < 3; index++)
        {
            writer.Write(EvidenceEvent.Create(
                "MCP_TOOL_CALL",
                "safe_echo",
                "allow",
                "allowed",
                1,
                serverId: "test"));
        }

        return (evidence, chain, key);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // Best effort.
        }
    }
}
