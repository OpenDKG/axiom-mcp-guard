// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;

namespace Axiom.McpGuard.Tests;

public sealed class PinInvalidationIntegrationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-pin-invalidation", Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task ToolListChangedInvalidatesThePinUntilTheNextList()
    {
        Directory.CreateDirectory(_root);
        var guard = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.dll");
        var mock = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.MockServer.dll");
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
        info.ArgumentList.Add("pin-invalidation");
        info.ArgumentList.Add("--pin");
        info.ArgumentList.Add(Path.Combine(_root, "pin.json"));
        info.ArgumentList.Add("--evidence");
        info.ArgumentList.Add(Path.Combine(_root, "evidence.jsonl"));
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
            Assert.Contains("\"result\"", await ReadAsync(process), StringComparison.Ordinal);
            await SendAsync(process, """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            Assert.Contains("notify_change", await ReadAsync(process), StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"notify_change","arguments":{}}}""");
            var notification = await ReadAsync(process);
            var notifyResult = await ReadAsync(process);
            Assert.Contains("tools/list_changed", notification, StringComparison.Ordinal);
            Assert.Contains("notified", notifyResult, StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}""");
            Assert.Contains("PIN-CHANGED", await ReadAsync(process), StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":5,"method":"tools/list","params":{}}""");
            Assert.Contains("notify_change", await ReadAsync(process), StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}""");
            Assert.Contains("hello", await ReadAsync(process), StringComparison.Ordinal);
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
