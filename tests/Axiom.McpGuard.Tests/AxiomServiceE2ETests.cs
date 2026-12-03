// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.Json;

namespace Axiom.McpGuard.Tests;

public sealed class AxiomServiceE2ETests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-axiom-e2e", Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task VerifyPinAndEnforcementEvaluateAreCalledOverTheNamedPipe()
    {
        Directory.CreateDirectory(_root);
        var pipe = "axiom-mcpguard-e2e-" + Guid.NewGuid().ToString("N");
        var ready = Path.Combine(_root, "stub.ready");
        var guard = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.dll");
        var mock = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.MockServer.dll");
        var stub = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.AxiomStub.dll");

        using var stubProcess = Process.Start(StartInfo(
            stub,
            "--pipe", pipe,
            "--block-tool", "read_file",
            "--block-target", "blocked-target",
            "--ready", ready)) ?? throw new InvalidOperationException("Could not start the Axiom stub.");

        using var guardProcess = Process.Start(StartInfo(
            guard,
            "--server-id", "axiom-e2e",
            "--pin", Path.Combine(_root, "pin.json"),
            "--evidence", Path.Combine(_root, "evidence.jsonl"),
            "--axiom-ipc",
            "--axiom-pipe", pipe,
            "--",
            OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet",
            mock,
            "--era", "legacy")) ?? throw new InvalidOperationException("Could not start the guard.");

        try
        {
            await WaitForFileAsync(ready);
            await SendAsync(guardProcess, """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""");
            Assert.Contains("\"result\"", await ReadAsync(guardProcess), StringComparison.Ordinal);

            await SendAsync(guardProcess, """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            var list = await ReadAsync(guardProcess);
            Assert.Contains("safe_echo", list, StringComparison.Ordinal);

            await SendAsync(guardProcess, """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}""");
            var echo = await ReadAsync(guardProcess);
            Assert.True(echo.Contains("hello", StringComparison.Ordinal), echo);

            var readFile = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = 4,
                method = "tools/call",
                @params = new { name = "read_file", arguments = new { path = "/tmp/id_rsa" } },
            });
            await SendAsync(guardProcess, readFile);
            Assert.Contains("PIN-CHANGED", await ReadAsync(guardProcess), StringComparison.Ordinal);

            await SendAsync(guardProcess, """{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"blocked-target"}}}""");
            Assert.Contains("AXIOM-STUB-BLOCK", await ReadAsync(guardProcess), StringComparison.Ordinal);
        }
        finally
        {
            Kill(guardProcess);
            Kill(stubProcess);
        }
    }

    private static ProcessStartInfo StartInfo(string assembly, params string[] arguments)
    {
        var info = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet",
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.ArgumentList.Add(assembly);
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        return info;
    }

    private static async Task WaitForFileAsync(string path)
    {
        for (var attempt = 0; attempt < 100; attempt++)
        {
            if (File.Exists(path))
            {
                return;
            }

            await Task.Delay(50).ConfigureAwait(false);
        }

        throw new TimeoutException($"The Axiom stub did not become ready: {path}");
    }

    private static async Task SendAsync(Process process, string json)
    {
        await process.StandardInput.WriteLineAsync(json).ConfigureAwait(false);
        await process.StandardInput.FlushAsync().ConfigureAwait(false);
    }

    private static async Task<string> ReadAsync(Process process)
    {
        var read = process.StandardOutput.ReadLineAsync();
        var completed = await Task.WhenAny(read, Task.Delay(TimeSpan.FromSeconds(5))).ConfigureAwait(false);
        if (completed != read)
        {
            var error = await process.StandardError.ReadToEndAsync().ConfigureAwait(false);
            throw new TimeoutException($"Timed out waiting for a proxy response. stderr: {error}");
        }

        return await read.ConfigureAwait(false)
            ?? throw new InvalidOperationException("The proxy closed stdout before a response.");
    }

    private static void Kill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // Already exited.
        }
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
