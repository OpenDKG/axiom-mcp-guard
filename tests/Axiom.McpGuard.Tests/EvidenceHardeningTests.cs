// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;
using System.Text;
using Axiom.McpGuard.Core.Audit;

namespace Axiom.McpGuard.Tests;

public sealed class EvidenceHardeningTests : IDisposable
{
    private readonly string _root = Path.Combine(
        Path.GetTempPath(),
        "axiom-mcpguard-evidence-hardening",
        Guid.NewGuid().ToString("N"));

    [Fact]
    public void WindowsKeyStoreWritesDpapiEnvelopeReloadsSameKeyAndRejectsTampering()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Directory.CreateDirectory(_root);
        var keyPath = Path.Combine(_root, "evidence.key");

        var created = EvidenceKeyStore.LoadOrCreate(keyPath);
        Assert.Equal(EvidenceKeyStore.KeyBytes, created.Length);

        var onDisk = File.ReadAllBytes(keyPath);
        Assert.True(onDisk.Length > EvidenceKeyStore.KeyBytes);
        Assert.Equal("DPAPI1", Encoding.ASCII.GetString(onDisk, 0, 6));
        Assert.NotEqual(created, onDisk);

        var reloaded = EvidenceKeyStore.LoadOrCreate(keyPath);
        Assert.Equal(created, reloaded);

        // Tamper with the DPAPI payload and ensure it is rejected instead of regenerating a key.
        var tampered = onDisk.ToArray();
        tampered[^1] ^= 0xFF;
        File.WriteAllBytes(keyPath, tampered);

        Assert.Throws<InvalidDataException>(() => EvidenceKeyStore.LoadOrCreate(keyPath));
    }

    [Fact]
    public void WindowsKeyStoreMigratesLegacyRawKeyAndPreservesExistingChainVerification()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Directory.CreateDirectory(_root);
        var keyPath = Path.Combine(_root, "legacy.key");
        var evidencePath = Path.Combine(_root, "evidence.jsonl");
        var chainPath = Path.Combine(_root, "evidence.chain.jsonl");

        var legacyKey = RandomNumberGenerator.GetBytes(EvidenceKeyStore.KeyBytes);
        File.WriteAllBytes(keyPath, legacyKey);

        // Write an evidence chain using the legacy 32-byte key before migration.
        var writer = new EvidenceWriter(evidencePath, chainPath, legacyKey);
        for (var index = 0; index < 3; index++)
        {
            writer.Write(EvidenceEvent.Create(
                "MCP_TOOL_CALL",
                $"tool_{index}",
                "allow",
                "allowed",
                2,
                serverId: "legacy"));
        }

        // Loading the legacy key on Windows must migrate the file in-place to DPAPI1 with the same key bytes.
        var migratedKey = EvidenceKeyStore.LoadOrCreate(keyPath);
        Assert.Equal(legacyKey, migratedKey);

        var onDisk = File.ReadAllBytes(keyPath);
        Assert.True(onDisk.Length > EvidenceKeyStore.KeyBytes);
        Assert.Equal("DPAPI1", Encoding.ASCII.GetString(onDisk, 0, 6));

        var reloadedKey = EvidenceKeyStore.LoadOrCreate(keyPath);
        Assert.Equal(legacyKey, reloadedKey);

        var verification = EvidenceChain.Verify(evidencePath, chainPath, reloadedKey);
        Assert.True(verification.Valid, verification.Error);
        Assert.Equal(3, verification.Entries);
    }

    [Fact]
    public void LoadLastHashThrowsInvalidDataExceptionOnCorruptedOrIncompleteLastLine()
    {
        Directory.CreateDirectory(_root);

        var malformedPath = Path.Combine(_root, "malformed.chain.jsonl");
        File.WriteAllText(malformedPath, "{\"entryHash\":\"abc\"}\n{not valid json\n");
        Assert.Throws<InvalidDataException>(() => EvidenceChain.LoadLastHash(malformedPath));

        var missingHashPath = Path.Combine(_root, "missing-hash.chain.jsonl");
        File.WriteAllText(missingHashPath, "{\"timestampUtc\":\"2026-01-01T00:00:00Z\"}\n");
        Assert.Throws<InvalidDataException>(() => EvidenceChain.LoadLastHash(missingHashPath));
    }

    [Fact]
    public async Task ConcurrentEvidenceWritersProduceValidVerifiableChain()
    {
        Directory.CreateDirectory(_root);
        var evidencePath = Path.Combine(_root, "concurrent.jsonl");
        var chainPath = Path.Combine(_root, "concurrent.chain.jsonl");
        var key = RandomNumberGenerator.GetBytes(EvidenceKeyStore.KeyBytes);

        var writerA = new EvidenceWriter(evidencePath, chainPath, key);
        var writerB = new EvidenceWriter(evidencePath, chainPath, key);

        const int writesPerWriter = 25;
        var taskA = Task.Run(() =>
        {
            for (var index = 0; index < writesPerWriter; index++)
            {
                writerA.Write(EvidenceEvent.Create(
                    "MCP_TOOL_CALL",
                    $"writerA_{index}",
                    "allow",
                    "allowed",
                    1,
                    serverId: "worker-a"));
            }
        });

        var taskB = Task.Run(() =>
        {
            for (var index = 0; index < writesPerWriter; index++)
            {
                writerB.Write(EvidenceEvent.Create(
                    "MCP_TOOL_CALL",
                    $"writerB_{index}",
                    "allow",
                    "allowed",
                    1,
                    serverId: "worker-b"));
            }
        });

        await Task.WhenAll(taskA, taskB);

        var result = EvidenceChain.Verify(evidencePath, chainPath, key);
        Assert.True(result.Valid, result.Error);
        Assert.Equal(writesPerWriter * 2, result.Entries);
    }

    [Fact]
    public void EvidenceWriterValidatesKeyLengthAndDefensivelyCopiesKey()
    {
        Directory.CreateDirectory(_root);
        var evidencePath = Path.Combine(_root, "defensive.jsonl");
        var chainPath = Path.Combine(_root, "defensive.chain.jsonl");

        Assert.Throws<ArgumentException>(() => new EvidenceWriter(evidencePath, chainPath, new byte[16]));

        var key = RandomNumberGenerator.GetBytes(EvidenceKeyStore.KeyBytes);
        var originalKey = key.ToArray();
        var writer = new EvidenceWriter(evidencePath, chainPath, key);

        // Mutate caller's key buffer after constructing the writer.
        Array.Clear(key);

        writer.Write(EvidenceEvent.Create(
            "MCP_TOOL_CALL",
            "safe_echo",
            "allow",
            "allowed",
            1,
            serverId: "copy-check"));

        var result = EvidenceChain.Verify(evidencePath, chainPath, originalKey);
        Assert.True(result.Valid, result.Error);
        Assert.Equal(1, result.Entries);
    }

    [Fact]
    public async Task ConcurrentKeyStoreLoadOrCreateResolvesToSingleKey()
    {
        Directory.CreateDirectory(_root);
        var keyPath = Path.Combine(_root, "race.key");

        var tasks = Enumerable.Range(0, 8)
            .Select(_ => Task.Run(() => EvidenceKeyStore.LoadOrCreate(keyPath)))
            .ToArray();

        var keys = await Task.WhenAll(tasks);
        for (var index = 1; index < keys.Length; index++)
        {
            Assert.Equal(keys[0], keys[index]);
        }
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best effort.
        }
    }
}
