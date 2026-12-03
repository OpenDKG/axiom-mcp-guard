// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Axiom.McpGuard.Core.JsonRpc;
using Axiom.McpGuard.Core.Pinning;
using Axiom.McpGuard.Core.Protocol;
using Axiom.McpGuard.Core.Proxy;

namespace Axiom.McpGuard.Tests;

public sealed class ProxyHardeningTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-hardening", Guid.NewGuid().ToString("N"));

    [Fact]
    public void DuplicateToolNameShadowingIsNotApprovedByPinStore()
    {
        Directory.CreateDirectory(_root);
        var store = new PinStore(Path.Combine(_root, "pin.json"));
        var identity = CreateIdentity();
        var tools = new[]
        {
            new ToolDefinition("read_file", "hash-benign"),
            new ToolDefinition("read_file", "hash-shadow"),
            new ToolDefinition("safe_echo", "hash-echo"),
        };

        var first = store.EvaluateAndUpdate(identity, tools, approveAll: true);

        Assert.Contains("read_file", first.UnapprovedTools);
        Assert.DoesNotContain("read_file", first.ApprovedTools);
        Assert.Contains("safe_echo", first.ApprovedTools);
        Assert.False(store.IsApproved("read_file", "hash-benign"));
        Assert.False(store.IsApproved("read_file", "hash-shadow"));
        Assert.True(store.IsApproved("safe_echo", "hash-echo"));

        // Even after approving one hash, a tools/list with duplicate names must still mark it unapproved.
        store.ApproveTool("read_file", "hash-benign");
        var second = store.EvaluateAndUpdate(identity, tools, approveAll: false);
        Assert.Contains("read_file", second.UnapprovedTools);
        Assert.DoesNotContain("read_file", second.ApprovedTools);
    }

    [Fact]
    public void CanonicalJsonRpcIdMatchesEscapedStringsAndNormalizedNumbers()
    {
        using var escapedString = JsonDocument.Parse("""{"jsonrpc":"2.0","id":"\u0061","method":"tools/call"}""");
        using var plainString = JsonDocument.Parse("""{"jsonrpc":"2.0","id":"a","result":{}}""");
        using var decimalNum = JsonDocument.Parse("""{"jsonrpc":"2.0","id":1.0,"method":"tools/call"}""");
        using var intNum = JsonDocument.Parse("""{"jsonrpc":"2.0","id":1,"result":{}}""");
        using var stringOne = JsonDocument.Parse("""{"jsonrpc":"2.0","id":"1","result":{}}""");

        Assert.Equal("s:a", JsonRpcMessage.GetCanonicalId(escapedString.RootElement));
        Assert.Equal(
            JsonRpcMessage.GetCanonicalId(escapedString.RootElement),
            JsonRpcMessage.GetCanonicalId(plainString.RootElement));

        Assert.Equal("n:1", JsonRpcMessage.GetCanonicalId(decimalNum.RootElement));
        Assert.Equal(
            JsonRpcMessage.GetCanonicalId(decimalNum.RootElement),
            JsonRpcMessage.GetCanonicalId(intNum.RootElement));

        Assert.NotEqual(
            JsonRpcMessage.GetCanonicalId(intNum.RootElement),
            JsonRpcMessage.GetCanonicalId(stringOne.RootElement));
    }

    [Fact]
    public async Task CanonicalJsonRpcIdStillInspectsServerResponsesEndToEnd()
    {
        Directory.CreateDirectory(_root);
        using var process = StartProxy("canonical-id", ["--trust-on-first-use"]);
        try
        {
            await SendAsync(process, """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}""");
            Assert.Contains("\"result\"", await ReadAsync(process), StringComparison.Ordinal);

            await SendAsync(process, """{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}""");
            Assert.Contains("safe_echo", await ReadAsync(process), StringComparison.Ordinal);

            // Send tasks/get with escaped string id "\u0061"; MockServer returns a secret in tasks/get result.
            // Even if echoed as "a" or "\u0061", canonical ID matching must inspect and block the secret.
            await SendAsync(process, """{"jsonrpc":"2.0","id":"\u0061","method":"tasks/get","params":{}}""");
            var escapedResp = await ReadAsync(process);
            Assert.Contains("-32001", escapedResp, StringComparison.Ordinal);

            // Send tasks/get with numeric id 1.0; MockServer returns a secret that must be blocked.
            await SendAsync(process, """{"jsonrpc":"2.0","id":1.0,"method":"tasks/get","params":{}}""");
            var numericResp = await ReadAsync(process);
            Assert.Contains("-32001", numericResp, StringComparison.Ordinal);
        }
        finally
        {
            StopProcess(process);
        }
    }

    [Fact]
    public async Task JsonRpcBatchArrayReturnsInvalidRequestAndDoesNotCrashProxy()
    {
        Directory.CreateDirectory(_root);
        using var process = StartProxy("batch-reject", ["--trust-on-first-use"]);
        try
        {
            await SendAsync(process, """[{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}]""");
            var batchError = await ReadAsync(process);
            Assert.Contains("-32600", batchError, StringComparison.Ordinal);

            // Proxy must still be alive and handle subsequent valid requests.
            await SendAsync(process, """{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}""");
            var initResponse = await ReadAsync(process);
            Assert.Contains("\"result\"", initResponse, StringComparison.Ordinal);
        }
        finally
        {
            StopProcess(process);
        }
    }

    [Fact]
    public void JsonRpcMessageHelpersGuardNonObjectRootsWithoutThrowing()
    {
        using var arrayDoc = JsonDocument.Parse("[1,2,3]");
        using var stringDoc = JsonDocument.Parse("\"hello\"");
        using var numberDoc = JsonDocument.Parse("42");

        foreach (var root in new[] { arrayDoc.RootElement, stringDoc.RootElement, numberDoc.RootElement })
        {
            Assert.Null(JsonRpcMessage.GetMethod(root));
            Assert.Null(JsonRpcMessage.GetParams(root));
            Assert.Null(JsonRpcMessage.GetResult(root));
            Assert.Null(JsonRpcMessage.GetError(root));
            Assert.False(JsonRpcMessage.TryGetId(root, out _));
            Assert.Null(JsonRpcMessage.GetIdRaw(root));
            Assert.Null(JsonRpcMessage.GetCanonicalId(root));
            Assert.False(JsonRpcMessage.IsRequest(root));
            Assert.False(JsonRpcMessage.IsNotification(root));
            Assert.False(JsonRpcMessage.IsResponse(root));
        }
    }

    [Fact]
    public void TrustOnFirstUseApprovesInitialListOnlyAndBlocksSubsequentNewOrMutatedTools()
    {
        Directory.CreateDirectory(_root);
        var store = new PinStore(Path.Combine(_root, "pin.json"));
        var identity = CreateIdentity();

        // First use (pin file does not exist): approveAll approves initial tools.
        var initial = store.EvaluateAndUpdate(
            identity,
            [new ToolDefinition("read_file", "hash-1")],
            approveAll: true);
        Assert.False(initial.HasUnapproved);
        Assert.Contains("read_file", initial.ApprovedTools);

        // Second tools/list with a mutated tool AND a newly added tool, even with approveAll: true!
        var second = store.EvaluateAndUpdate(
            identity,
            [
                new ToolDefinition("read_file", "hash-mutated"),
                new ToolDefinition("exec_shell", "hash-new"),
            ],
            approveAll: true);

        Assert.True(second.HasUnapproved);
        Assert.Contains("read_file", second.UnapprovedTools);
        Assert.Contains("exec_shell", second.UnapprovedTools);
        Assert.Empty(second.ApprovedTools);

        // Original approved hash must still be intact on disk, and new/mutated ones must be pending.
        Assert.True(store.IsApproved("read_file", "hash-1"));
        Assert.False(store.IsApproved("read_file", "hash-mutated"));
        Assert.False(store.IsApproved("exec_shell", "hash-new"));
        Assert.Contains(store.ListPending(), p => p.Name == "read_file" && p.DefinitionSha256 == "hash-mutated");
        Assert.Contains(store.ListPending(), p => p.Name == "exec_shell" && p.DefinitionSha256 == "hash-new");
    }

    [Fact]
    public void ServerIdentityChangeDoesNotOverwriteApprovedIdentityOnDisk()
    {
        Directory.CreateDirectory(_root);
        var store = new PinStore(Path.Combine(_root, "pin.json"));
        var originalIdentity = CreateIdentity();
        store.EvaluateAndUpdate(
            originalIdentity,
            [new ToolDefinition("read_file", "hash-1")],
            approveAll: true);

        var changedIdentity = originalIdentity with { ExecutableSha256 = "tampered-exe-hash" };
        var evaluation = store.EvaluateAndUpdate(
            changedIdentity,
            [new ToolDefinition("read_file", "hash-1")],
            approveAll: true);

        Assert.True(evaluation.ServerIdentityChanged);
        Assert.Empty(evaluation.ApprovedTools);
        Assert.Contains("read_file", evaluation.UnapprovedTools);

        var onDisk = store.Load();
        Assert.NotNull(onDisk);
        Assert.Equal(originalIdentity.ExecutableSha256, onDisk.Server.Identity.ExecutableSha256);
        Assert.Single(onDisk.Server.Tools);
        Assert.Equal("read_file", onDisk.Server.Tools[0].Name);
        Assert.Equal("hash-1", onDisk.Server.Tools[0].DefinitionSha256);
    }

    [Fact]
    public void CorruptedPinFileFailsClosedInsteadOfResetting()
    {
        Directory.CreateDirectory(_root);
        var pinPath = Path.Combine(_root, "pin.json");
        File.WriteAllText(pinPath, "null");
        var store = new PinStore(pinPath);

        Assert.Throws<InvalidDataException>(() => store.Load());
    }

    [Fact]
    public void JsonCanonicalizerEscapesControlCharactersIntoValidJson()
    {
        var input = "a\bb\fc\0d\u0001\u001fe\nf\rg\th\"i\\j";
        var escaped = JsonCanonicalizer.Escape(input);

        Assert.Contains("\\u0000", escaped, StringComparison.Ordinal);
        Assert.Contains("\\u0008", escaped, StringComparison.Ordinal);
        Assert.Contains("\\u000c", escaped, StringComparison.Ordinal);
        Assert.Contains("\\u0001", escaped, StringComparison.Ordinal);
        Assert.Contains("\\u001f", escaped, StringComparison.Ordinal);

        using var parsed = JsonDocument.Parse($"\"{escaped}\"");
        Assert.Equal(input, parsed.RootElement.GetString());
    }

    [Fact]
    public async Task ProgramDoesNotHijackVersionPlacedAfterDoubleDash()
    {
        Directory.CreateDirectory(_root);
        var guard = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.dll");
        Assert.True(File.Exists(guard), $"Missing guard assembly: {guard}");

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
        info.ArgumentList.Add("version-passthrough");
        info.ArgumentList.Add("--pin");
        info.ArgumentList.Add(Path.Combine(_root, "pin.json"));
        info.ArgumentList.Add("--evidence");
        info.ArgumentList.Add(Path.Combine(_root, "evidence.jsonl"));
        info.ArgumentList.Add("--");
        info.ArgumentList.Add(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        info.ArgumentList.Add("--version");

        using var process = Process.Start(info) ?? throw new InvalidOperationException("Could not start guard.");
        try
        {
            process.StandardInput.Close();
            var stdout = await process.StandardOutput.ReadToEndAsync();
            var stderr = await process.StandardError.ReadToEndAsync();
            Assert.True(process.WaitForExit(5000), $"Guard did not exit in time. stderr: {stderr}");

            // If Program.cs hijacked --version, stdout would contain "Axiom.McpGuard 0.1.0-phase0".
            Assert.DoesNotContain("Axiom.McpGuard", stdout, StringComparison.Ordinal);
            // The guard actually started the proxy (logged banner to stderr).
            Assert.Contains("Axiom MCP Guard: server=version-passthrough", stderr, StringComparison.Ordinal);
        }
        finally
        {
            StopProcess(process);
        }
    }

    [Fact]
    public async Task JsonRpcFramerSynchronizesConcurrentWritesAndSanitizesNewlines()
    {
        using var output = new MemoryStream();
        using var framer = new JsonRpcFramer(Stream.Null, output);

        var tasks = Enumerable.Range(0, 32)
            .Select(i => framer.WriteLineAsync($"{{\"id\":{i},\"text\":\"line{i}\"}}\r\n"))
            .ToArray();
        await Task.WhenAll(tasks);

        var lines = Encoding.UTF8.GetString(output.ToArray())
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(32, lines.Length);
        foreach (var line in lines)
        {
            using var doc = JsonDocument.Parse(line);
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
        }
    }

    [Fact]
    public void TargetExtractorPrefersHighRiskKeyOverFirstBenignKey()
    {
        using var doc = JsonDocument.Parse("""{"path":"notes.txt","command":"rm -rf /tmp/test"}""");
        var target = TargetExtractor.Extract(doc.RootElement, "fallback");

        Assert.Equal("rm -rf /tmp/test", target);

        using var doc2 = JsonDocument.Parse("""{"source":"notes.txt","destination":"/home/user/.ssh/id_rsa"}""");
        var target2 = TargetExtractor.Extract(doc2.RootElement, "fallback");

        Assert.Equal("/home/user/.ssh/id_rsa", target2);
    }

    [Fact]
    public async Task DoctorCommandReportsFailOnCorruptedPinInsteadOfCrashing()
    {
        Directory.CreateDirectory(_root);
        var pinPath = Path.Combine(_root, "corrupt.json");
        File.WriteAllText(pinPath, "{not-valid-json");

        var guard = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.dll");
        var info = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet",
            WorkingDirectory = _root,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.ArgumentList.Add(guard);
        info.ArgumentList.Add("doctor");
        info.ArgumentList.Add("--pin");
        info.ArgumentList.Add(pinPath);
        info.ArgumentList.Add("--skip-axiom");

        using var process = Process.Start(info) ?? throw new InvalidOperationException("Could not start doctor.");
        var stdout = await process.StandardOutput.ReadToEndAsync();
        Assert.True(process.WaitForExit(5000));
        Assert.Equal(1, process.ExitCode);
        Assert.Contains("FAIL pin file", stdout, StringComparison.Ordinal);
    }

    private Process StartProxy(string serverId, string[] extraOptions)
    {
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
        info.ArgumentList.Add(serverId);
        info.ArgumentList.Add("--pin");
        info.ArgumentList.Add(Path.Combine(_root, $"{serverId}.pin.json"));
        info.ArgumentList.Add("--evidence");
        info.ArgumentList.Add(Path.Combine(_root, $"{serverId}.evidence.jsonl"));
        foreach (var opt in extraOptions)
        {
            info.ArgumentList.Add(opt);
        }

        info.ArgumentList.Add("--");
        info.ArgumentList.Add(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        info.ArgumentList.Add(mock);
        info.ArgumentList.Add("--era");
        info.ArgumentList.Add("legacy");

        return Process.Start(info) ?? throw new InvalidOperationException("Could not start guard.");
    }

    private ServerIdentity CreateIdentity() => new(
        "hardening-test",
        "server.exe",
        "exe-hash",
        "args-hash",
        _root,
        ["PATH"],
        "legacy");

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

    private static void StopProcess(Process process)
    {
        try
        {
            process.StandardInput.Close();
        }
        catch (InvalidOperationException)
        {
            // Already closed or not redirected.
        }

        try
        {
            if (!process.WaitForExit(3000))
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
