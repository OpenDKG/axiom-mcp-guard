// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Pipes;
using System.Text;
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;

namespace Axiom.McpGuard.Tests;

public sealed class AxiomIpcClientTests
{
    [Fact]
    public async Task SendsEnforcementEvaluateAndReadsTheVerdict()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var pipeName = "axiom-mcpguard-test-" + Guid.NewGuid().ToString("N");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        var serverTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(
                pipeName,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync(timeout.Token).ConfigureAwait(false);
            var requestLine = await new IpcLineReader(server)
                .ReadLineAsync(IpcProtocol.MaxResponseBytes, timeout.Token)
                .ConfigureAwait(false);
            Assert.NotNull(requestLine);
            Assert.Contains("enforcement.evaluate", requestLine, StringComparison.Ordinal);
            Assert.Contains("mcpContext", requestLine, StringComparison.Ordinal);

            using var requestDoc = System.Text.Json.JsonDocument.Parse(requestLine);
            var requestId = requestDoc.RootElement.GetProperty("id").GetString();
            var response = $$$"""
                {"id":"{{{requestId}}}","ok":true,"result":{"requestId":"r1","decision":"block","ruleId":"policy:test","reasonCode":"test","availableStrength":"hostHook","requireUserApproval":false,"canEnforce":true,"blackboxSignalId":null,"evaluatedUtc":"2026-12-03T00:00:00Z","policyRevision":"1","receiptResult":"receipt"}}
                """;
            await IpcLineWriter.WriteLineAsync(server, response, timeout.Token).ConfigureAwait(false);
        }, timeout.Token);

        var client = new AxiomIpcClient(pipeName, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        var verdict = await client.EvaluateAsync(
            new EnforcementEvaluateRequest
            {
                RequestId = "r1",
                AgentId = "mcp:test",
                HostAdapter = "mcp-guard",
                Kind = "ToolCall",
                Target = "read_file",
                HostSupportsDeny = true,
                UtcTime = DateTimeOffset.UtcNow,
                McpContext = new McpContext
                {
                    ServerId = "test",
                    McpTool = "read_file",
                    ToolSchemaHash = "schema",
                    ArgumentsHash = "args",
                    ServerExecutableHash = "exe",
                    ProtocolEra = "modern",
                    PinRevision = 1,
                },
            },
            timeout.Token);

        await serverTask;
        Assert.Equal("block", verdict.Decision);
        Assert.True(verdict.CanEnforce);
    }

    [Fact]
    public async Task MissingServiceFallsBackToTheLocalVerdict()
    {
        var pipeName = "axiom-mcpguard-missing-" + Guid.NewGuid().ToString("N");
        var client = new AxiomIpcClient(pipeName, TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(200));
        var provider = new AxiomIpcVerdictProvider(client);
        var context = new Axiom.McpGuard.Core.Enforcement.ToolCallContext(
            "test",
            "safe_echo",
            "safe_echo",
            "args",
            "schema",
            "server.exe",
            "exe",
            "legacy",
            1,
            string.Empty,
            System.Text.Json.JsonDocument.Parse("{}").RootElement.Clone(),
            Axiom.McpGuard.Core.Inspection.InspectionResult.Empty,
            new Axiom.McpGuard.Core.Pinning.PinEvaluation(false, Array.Empty<string>(), ["safe_echo"], "approved"));

        var verdict = await provider.EvaluateAsync(context, CancellationToken.None);

        Assert.Equal(Axiom.McpGuard.Core.Enforcement.GuardDecision.Unavailable, verdict.Decision);
        Assert.False(provider.ServiceAvailable);
    }
}
