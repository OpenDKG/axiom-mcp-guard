// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using Axiom.McpGuard.Core.Audit;

namespace Axiom.McpGuard.Tests;

public sealed class EvidenceChainIntegrationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-chain-e2e", Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task ProxyWritesAVerifiableChain()
    {
        Directory.CreateDirectory(_root);
        var guard = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.dll");
        var mock = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.MockServer.dll");
        var evidence = Path.Combine(_root, "evidence.jsonl");
        var info = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet",
            WorkingDirectory = _root,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.ArgumentList.Add(guard);
        info.ArgumentList.Add("--server-id");
        info.ArgumentList.Add("chain-e2e");
        info.ArgumentList.Add("--pin");
        info.ArgumentList.Add(Path.Combine(_root, "pin.json"));
        info.ArgumentList.Add("--evidence");
        info.ArgumentList.Add(evidence);
        info.ArgumentList.Add("--evidence-chain");
        info.ArgumentList.Add("--trust-on-first-use");
        info.ArgumentList.Add("--");
        info.ArgumentList.Add(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        info.ArgumentList.Add(mock);
        info.ArgumentList.Add("--era");
        info.ArgumentList.Add("legacy");

        using var process = Process.Start(info) ?? throw new InvalidOperationException("Could not start the guard.");
        try
        {
            await SendAsync(process, """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""");
            await ReadAsync(process);
            await SendAsync(process, """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            await ReadAsync(process);
            await SendAsync(process, """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}""");
            await ReadAsync(process);
        }
        finally
        {
            try { process.StandardInput.Close(); } catch (InvalidOperationException) { }
            if (!process.WaitForExit(3000)) { process.Kill(entireProcessTree: true); }
        }

        var key = File.ReadAllBytes(evidence + ".key");
        var result = EvidenceChain.Verify(evidence, evidence + ".chain.jsonl", key);
        Assert.True(result.Valid, result.Error);
        Assert.True(result.Entries >= 2);
    }

    private static async Task SendAsync(Process process, string json)
    {
        await process.StandardInput.WriteLineAsync(json);
        await process.StandardInput.FlushAsync();
    }

    private static async Task<string> ReadAsync(Process process)
    {
        var read = process.StandardOutput.ReadLineAsync();
        var completed = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(5)));
        if (completed != read)
        {
            var error = await process.StandardError.ReadToEndAsync();
            throw new TimeoutException($"Timed out waiting for a proxy response. stderr: {error}");
        }

        return await read ?? throw new InvalidOperationException("The proxy closed stdout before a response.");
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
