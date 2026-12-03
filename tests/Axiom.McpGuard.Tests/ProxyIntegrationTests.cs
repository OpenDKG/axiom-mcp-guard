// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.Json;

namespace Axiom.McpGuard.Tests;

public sealed class ProxyIntegrationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-e2e", Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task LegacyServerAllowsEchoAndBlocksProtectedPath()
    {
        Directory.CreateDirectory(Path.Combine(_root, ".ssh"));
        var protectedPath = Path.Combine(_root, ".ssh", "id_rsa");
        File.WriteAllText(protectedPath, "fake");

        var guard = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.dll");
        var mock = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.MockServer.dll");
        Assert.True(File.Exists(guard), $"Missing guard assembly: {guard}");
        Assert.True(File.Exists(mock), $"Missing mock server assembly: {mock}");

        var startInfo = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet",
            WorkingDirectory = _root,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add(guard);
        startInfo.ArgumentList.Add("--server-id");
        startInfo.ArgumentList.Add("e2e");
        startInfo.ArgumentList.Add("--pin");
        startInfo.ArgumentList.Add(Path.Combine(_root, "pin.json"));
        startInfo.ArgumentList.Add("--evidence");
        startInfo.ArgumentList.Add(Path.Combine(_root, "evidence.jsonl"));
        startInfo.ArgumentList.Add("--trust-on-first-use");
        startInfo.ArgumentList.Add("--");
        startInfo.ArgumentList.Add(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        startInfo.ArgumentList.Add(mock);
        startInfo.ArgumentList.Add("--era");
        startInfo.ArgumentList.Add("legacy");

        using var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Could not start the guard.");
        try
        {
            await SendAsync(process, """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""");
            var init = await ReadAsync(process);
            Assert.Contains("\"result\"", init, StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            var list = await ReadAsync(process);
            Assert.Contains("safe_echo", list, StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}""");
            var echo = await ReadAsync(process);
            Assert.Contains("hello", echo, StringComparison.Ordinal);

            var request = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = 4,
                method = "tools/call",
                @params = new
                {
                    name = "read_file",
                    arguments = new { path = protectedPath },
                },
            });
            await SendAsync(process, request);
            var blocked = await ReadAsync(process);
            Assert.Contains("PATH-001", blocked, StringComparison.Ordinal);
        }
        finally
        {
            try
            {
                process.StandardInput.Close();
            }
            catch (InvalidOperationException)
            {
                // Already closed.
            }

            if (!process.WaitForExit(3000))
            {
                process.Kill(entireProcessTree: true);
            }
        }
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
