// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.Json;

namespace Axiom.McpGuard.Tests;

public sealed class AuditModeIntegrationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-audit", Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task AuditModeAllowsAndRecordsWouldBlock()
    {
        Directory.CreateDirectory(Path.Combine(_root, ".ssh"));
        var protectedPath = Path.Combine(_root, ".ssh", "id_rsa");
        File.WriteAllText(protectedPath, "fake");
        var evidence = Path.Combine(_root, "evidence.jsonl");

        using var process = Start("audit", trustOnFirstUse: true, evidence);
        try
        {
            await InitializeAsync(process);
            var request = JsonSerializer.Serialize(new
            {
                jsonrpc = "2.0",
                id = 3,
                method = "tools/call",
                @params = new { name = "read_file", arguments = new { path = protectedPath } },
            });
            await SendAsync(process, request);
            var result = await ReadAsync(process);

            Assert.Contains("\"result\"", result, StringComparison.Ordinal);
            Assert.Contains("file:", result, StringComparison.Ordinal);

            process.StandardInput.Close();
            Assert.True(process.WaitForExit(3000), "guard did not exit");
            var log = await File.ReadAllTextAsync(evidence);
            Assert.Contains("MCP_TOOL_CALL", log, StringComparison.Ordinal);
            Assert.Contains("would_block", log, StringComparison.Ordinal);
            Assert.Contains("PATH-001", log, StringComparison.Ordinal);
        }
        finally
        {
            Kill(process);
        }
    }

    [Fact]
    public async Task WithoutPinApprovalToolCallsAreBlocked()
    {
        using var process = Start("enforce", trustOnFirstUse: false, Path.Combine(_root, "evidence.jsonl"));
        try
        {
            await InitializeAsync(process);
            await SendAsync(process, """{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"safe_echo","arguments":{"text":"hello"}}}""");
            var result = await ReadAsync(process);

            Assert.Contains("PIN-CHANGED", result, StringComparison.Ordinal);
        }
        finally
        {
            Kill(process);
        }
    }

    private Process Start(string mode, bool trustOnFirstUse, string evidence)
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
        info.ArgumentList.Add("audit-e2e");
        info.ArgumentList.Add("--pin");
        info.ArgumentList.Add(Path.Combine(_root, "pin.json"));
        info.ArgumentList.Add("--evidence");
        info.ArgumentList.Add(evidence);
        if (string.Equals(mode, "audit", StringComparison.Ordinal))
        {
            info.ArgumentList.Add("--audit");
        }

        if (trustOnFirstUse)
        {
            info.ArgumentList.Add("--trust-on-first-use");
        }

        info.ArgumentList.Add("--");
        info.ArgumentList.Add(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        info.ArgumentList.Add(mock);
        info.ArgumentList.Add("--era");
        info.ArgumentList.Add("legacy");
        return Process.Start(info) ?? throw new InvalidOperationException("Could not start the guard.");
    }

    private static async Task InitializeAsync(Process process)
    {
        await SendAsync(process, """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""");
        Assert.Contains("\"result\"", await ReadAsync(process), StringComparison.Ordinal);
        await SendAsync(process, """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
        Assert.Contains("safe_echo", await ReadAsync(process), StringComparison.Ordinal);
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
