// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Pipes;
using System.Text.Json;
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;

namespace Axiom.McpGuard.AxiomStub;

/// <summary>
/// Contract-faithful local stand-in for Axiom's service IPC. It implements the exact envelope and
/// the two commands the guard needs: mcp.verify_pin and enforcement.evaluate. It is a test harness,
/// not the production Axiom service.
/// </summary>
internal static class Program
{
    private static readonly string[] Commands = ["enforcement.evaluate", "mcp.verify_pin"];
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private static string _pipe = IpcPipe.Name;
    private static string? _blockTool;
    private static string? _blockTarget;
    private static bool _blockAll;
    private static string? _readyFile;

    private static async Task<int> Main(string[] args)
    {
        for (var index = 0; index < args.Length; index++)
        {
            switch (args[index])
            {
                case "--pipe" when index + 1 < args.Length:
                    _pipe = args[++index];
                    break;
                case "--block-tool" when index + 1 < args.Length:
                    _blockTool = args[++index];
                    break;
                case "--block-target" when index + 1 < args.Length:
                    _blockTarget = args[++index];
                    break;
                case "--block-all":
                    _blockAll = true;
                    break;
                case "--ready" when index + 1 < args.Length:
                    _readyFile = args[++index];
                    break;
            }
        }

        using var cancellation = new CancellationTokenSource();
        Console.CancelKeyPress += (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };

        var signaled = false;
        while (!cancellation.IsCancellationRequested)
        {
            await using var server = new NamedPipeServerStream(
                _pipe,
                PipeDirection.InOut,
                1,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            if (!signaled && _readyFile is not null)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_readyFile))!);
                await File.WriteAllTextAsync(_readyFile, "ready", cancellation.Token).ConfigureAwait(false);
                signaled = true;
            }

            try
            {
                await server.WaitForConnectionAsync(cancellation.Token).ConfigureAwait(false);
                var line = await new IpcLineReader(server)
                    .ReadLineAsync(IpcProtocol.MaxResponseBytes, cancellation.Token)
                    .ConfigureAwait(false);
                if (line is null)
                {
                    continue;
                }

                var response = Handle(line);
                await IpcLineWriter.WriteLineAsync(server, response, cancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return 0;
            }
            catch (IOException)
            {
                // A disconnected client; accept the next one.
            }
        }

        return 0;
    }

    private static string Handle(string line)
    {
        using var document = JsonDocument.Parse(line);
        var root = document.RootElement;
        var id = root.TryGetProperty("id", out var idValue) ? idValue.GetRawText() : "null";
        var type = root.TryGetProperty("type", out var typeValue) && typeValue.ValueKind == JsonValueKind.String
            ? typeValue.GetString() ?? string.Empty
            : string.Empty;
        var payload = root.TryGetProperty("payload", out var payloadValue) ? payloadValue : default;

        return type switch
        {
            "mcp.verify_pin" => VerifyPin(id, payload),
            "enforcement.evaluate" => Evaluate(id, payload),
            "capabilities" => Ok(id, new { commands = Commands }),
            _ => Error(id, "unknown_command", $"Unknown command: {type}"),
        };
    }

    private static string VerifyPin(string id, JsonElement payload)
    {
        var tools = new List<string>();
        if (payload.ValueKind == JsonValueKind.Object &&
            payload.TryGetProperty("tools", out var toolsValue) &&
            toolsValue.ValueKind == JsonValueKind.Array)
        {
            foreach (var tool in toolsValue.EnumerateArray())
            {
                if (tool.ValueKind == JsonValueKind.Object &&
                    tool.TryGetProperty("name", out var name) &&
                    name.ValueKind == JsonValueKind.String)
                {
                    tools.Add(name.GetString() ?? string.Empty);
                }
            }
        }

        var approved = tools
            .Where(tool => !string.Equals(tool, _blockTool, StringComparison.Ordinal))
            .OrderBy(tool => tool, StringComparer.Ordinal)
            .ToArray();
        var blocked = tools
            .Where(tool => string.Equals(tool, _blockTool, StringComparison.Ordinal))
            .OrderBy(tool => tool, StringComparer.Ordinal)
            .ToArray();

        return Ok(id, new
        {
            pinRevision = 42,
            approved,
            blocked,
            reason = "contract stub",
            requiresApproval = blocked.Length > 0,
        });
    }

    private static string Evaluate(string id, JsonElement payload)
    {
        var requestId = GetString(payload, "requestId") ?? "stub";
        var target = GetString(payload, "target") ?? string.Empty;
        var tool = string.Empty;
        if (payload.ValueKind == JsonValueKind.Object &&
            payload.TryGetProperty("mcpContext", out var context) &&
            context.ValueKind == JsonValueKind.Object)
        {
            tool = GetString(context, "mcpTool") ?? string.Empty;
        }

        var block = _blockAll ||
                    (!string.IsNullOrWhiteSpace(_blockTool) && string.Equals(tool, _blockTool, StringComparison.Ordinal)) ||
                    (!string.IsNullOrWhiteSpace(_blockTarget) && target.Contains(_blockTarget, StringComparison.OrdinalIgnoreCase));

        return Ok(id, new
        {
            requestId,
            decision = block ? "block" : "allow",
            ruleId = block ? "AXIOM-STUB-BLOCK" : "AXIOM-STUB-ALLOW",
            reasonCode = block ? "stub-block" : "stub-allow",
            availableStrength = "hostHook",
            requireUserApproval = false,
            canEnforce = true,
            blackboxSignalId = (string?)null,
            evaluatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            policyRevision = "stub-1",
            receiptResult = block ? "blocked" : "allowed",
        });
    }

    private static string? GetString(JsonElement value, string name) =>
        value.ValueKind == JsonValueKind.Object &&
        value.TryGetProperty(name, out var property) &&
        property.ValueKind == JsonValueKind.String
            ? property.GetString()
            : null;

    private static string Ok(string id, object result) => JsonSerializer.Serialize(new
    {
        id = JsonDocument.Parse(id).RootElement.Clone(),
        ok = true,
        result,
    }, JsonOptions);

    private static string Error(string id, string code, string message) => JsonSerializer.Serialize(new
    {
        id = JsonDocument.Parse(id).RootElement.Clone(),
        ok = false,
        error = new { code, message },
    }, JsonOptions);
}
