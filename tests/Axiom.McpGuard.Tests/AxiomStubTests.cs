// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;

namespace Axiom.McpGuard.Tests;

public sealed class AxiomStubTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-stub", Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task VerifyPinReadsTheContractResponse()
    {
        Directory.CreateDirectory(_root);
        var pipe = "axiom-mcpguard-stub-" + Guid.NewGuid().ToString("N");
        var ready = Path.Combine(_root, "ready");
        var stub = Path.Combine(AppContext.BaseDirectory, "Axiom.McpGuard.AxiomStub.dll");
        var info = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        info.ArgumentList.Add(stub);
        info.ArgumentList.Add("--pipe");
        info.ArgumentList.Add(pipe);
        info.ArgumentList.Add("--block-tool");
        info.ArgumentList.Add("read_file");
        info.ArgumentList.Add("--ready");
        info.ArgumentList.Add(ready);

        using var process = Process.Start(info) ?? throw new InvalidOperationException("Could not start stub.");
        try
        {
            for (var attempt = 0; attempt < 100 && !File.Exists(ready); attempt++)
            {
                await Task.Delay(50);
            }

            Assert.True(File.Exists(ready), "stub did not become ready");
            var client = new AxiomIpcClient(pipe, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
            var response = await client.VerifyPinAsync(
                new VerifyPinRequest
                {
                    ServerId = "test",
                    ExecutablePath = "server.exe",
                    ExecutableSha256 = "exe",
                    ArgsSha256 = "args",
                    Cwd = _root,
                    EnvKeys = ["PATH"],
                    ProtocolEra = "modern",
                    Tools =
                    [
                        new VerifyPinTool { Name = "safe_echo", DefinitionSha256 = "a" },
                        new VerifyPinTool { Name = "read_file", DefinitionSha256 = "b" },
                    ],
                },
                CancellationToken.None);

            Assert.Equal(42, response.PinRevision);
            Assert.Contains("safe_echo", response.Approved);
            Assert.Contains("read_file", response.Blocked);

            var capabilities = await client.CapabilitiesAsync(CancellationToken.None);
            Assert.Contains("mcp.verify_pin", capabilities.Commands);
            Assert.Contains("enforcement.evaluate", capabilities.Commands);
        }
        finally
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
