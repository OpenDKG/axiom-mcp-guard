// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using Axiom.McpGuard.Core.Audit;
using Axiom.McpGuard.Core.Diagnostics;
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;
using Axiom.McpGuard.Core.JsonRpc;
using Axiom.McpGuard.Core.Pinning;

namespace Axiom.McpGuard;

/// <summary>
/// Connector-only health check. It never starts an MCP server and never changes a pin.
/// </summary>
internal static class DoctorCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }

        var options = Parse(args);
        var failures = 0;
        var warnings = 0;

        PinFile? pin = null;
        if (options.TryGetValue("pin", out var pinPath) && !string.IsNullOrWhiteSpace(pinPath))
        {
            var store = new PinStore(pinPath);
            try
            {
                pin = store.Load();
                if (pin is null)
                {
                    Fail("pin file", $"not found: {store.Path}");
                    failures++;
                }
                else
                {
                    Ok("pin file", $"{store.Path} ({pin.Server.Tools.Count} approved, {pin.Server.PendingTools?.Count ?? 0} pending)");
                    if (pin.Server.PendingTools is { Count: > 0 } pending)
                    {
                        Warn("pending tools", $"{pending.Count} tool(s) require approval");
                        warnings++;
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
            {
                Fail("pin file", $"unreadable or invalid ({store.Path}): {exception.Message}");
                failures++;
            }
        }
        else
        {
            Warn("pin file", "not specified; use --pin <path>");
            warnings++;
        }

        var executable = options.TryGetValue("server", out var serverPath) && !string.IsNullOrWhiteSpace(serverPath)
            ? serverPath
            : pin?.Server.Identity.ExecutablePath;
        if (string.IsNullOrWhiteSpace(executable))
        {
            Warn("server", "no executable path in the pin file; use --server <path>");
            warnings++;
        }
        else if (!File.Exists(executable))
        {
            Fail("server", $"not found: {executable}");
            failures++;
        }
        else
        {
            try
            {
                var actual = Hashing.Sha256File(executable);
                if (pin is not null &&
                    !string.Equals(actual, pin.Server.Identity.ExecutableSha256, StringComparison.Ordinal))
                {
                    Fail("server hash", "the executable changed since the pin was approved");
                    failures++;
                }
                else
                {
                    Ok("server", executable);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                Fail("server", $"could not hash executable ({executable}): {exception.Message}");
                failures++;
            }
        }

        if (options.TryGetValue("evidence", out var evidencePath) && !string.IsNullOrWhiteSpace(evidencePath))
        {
            if (!CheckEvidence(evidencePath, out var detail))
            {
                Warn("evidence", detail);
                warnings++;
            }
            else
            {
                Ok("evidence", detail);
            }
        }

        if (options.TryGetValue("chain", out var chainPath) && !string.IsNullOrWhiteSpace(chainPath))
        {
            if (!options.TryGetValue("evidence", out var chainEvidence) || string.IsNullOrWhiteSpace(chainEvidence))
            {
                Fail("evidence chain", "--chain requires --evidence");
                failures++;
            }
            else
            {
                var keyPath = options.GetValueOrDefault("chain-key", chainEvidence + ".key");
                try
                {
                    var key = File.ReadAllBytes(Path.GetFullPath(keyPath));
                    var chainResult = EvidenceChain.Verify(chainEvidence, chainPath, key);
                    if (chainResult.Valid)
                    {
                        Ok("evidence chain", $"{chainResult.Entries} entries");
                    }
                    else
                    {
                        Fail("evidence chain", chainResult.Error ?? "invalid");
                        failures++;
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException)
                {
                    Fail("evidence chain", exception.Message);
                    failures++;
                }
            }
        }

        if (options.TryGetValue("config", out var configPath) && !string.IsNullOrWhiteSpace(configPath))
        {
            var expected = options.GetValueOrDefault("expect", "Axiom.McpGuard");
            var result = ConfigInspector.Inspect(configPath, expected);
            if (!result.Exists || !result.Readable || !result.ContainsExpected)
            {
                Fail("config", result.Detail);
                failures++;
            }
            else
            {
                Ok("config", $"{Path.GetFullPath(configPath)} ({result.Length} bytes): {result.Detail}");
            }
        }

        if (!options.ContainsKey("skip-axiom"))
        {
            var pipe = options.TryGetValue("axiom-pipe", out var pipeName) && !string.IsNullOrWhiteSpace(pipeName)
                ? pipeName
                : IpcPipe.Name;
            var client = new AxiomIpcClient(pipe, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
            try
            {
                var capabilities = await client.CapabilitiesAsync(CancellationToken.None).ConfigureAwait(false);
                var commands = capabilities.Commands ?? [];
                var hasPin = commands.Contains("mcp.verify_pin", StringComparer.Ordinal);
                var hasEvaluate = commands.Contains("enforcement.evaluate", StringComparer.Ordinal);
                if (hasPin && hasEvaluate)
                {
                    Ok("Axiom", $"{pipe}: mcp.verify_pin + enforcement.evaluate");
                }
                else
                {
                    Warn(
                        "Axiom",
                        $"{pipe}: missing {(!hasPin ? "mcp.verify_pin" : "enforcement.evaluate")}; Lite fallback is active");
                    warnings++;
                }
            }
            catch (IpcClientException exception)
            {
                Warn("Axiom", $"{pipe}: unavailable ({exception.Code}); Lite mode is still usable");
                warnings++;
            }
        }

        Console.WriteLine();
        Console.WriteLine(failures == 0
            ? warnings == 0 ? "Doctor: OK" : $"Doctor: OK with {warnings} warning(s)"
            : $"Doctor: {failures} failure(s), {warnings} warning(s)");
        return failures == 0 ? 0 : 1;
    }

    private static bool CheckEvidence(string path, out string detail)
    {
        var full = Path.GetFullPath(path);
        if (File.Exists(full))
        {
            try
            {
                using var stream = new FileStream(full, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
                detail = $"{full} (writable)";
                return true;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                detail = $"{full} is not writable: {exception.Message}";
                return false;
            }
        }

        var directory = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(directory) && !Directory.Exists(directory))
        {
            detail = $"{full} (directory does not exist yet)";
            return false;
        }

        detail = $"{full} (will be created on first event)";
        return true;
    }

    private static void Ok(string name, string detail) => Console.WriteLine($"OK   {name,-12} {detail}");

    private static void Warn(string name, string detail) => Console.WriteLine($"WARN {name,-12} {detail}");

    private static void Fail(string name, string detail) => Console.WriteLine($"FAIL {name,-12} {detail}");

    private static Dictionary<string, string> Parse(string[] args)
    {
        var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];
            if (!argument.StartsWith("--", StringComparison.Ordinal))
            {
                continue;
            }

            var name = argument[2..];
            if (index + 1 < args.Length && !args[index + 1].StartsWith("--", StringComparison.Ordinal))
            {
                options[name] = args[++index];
            }
            else
            {
                options[name] = "true";
            }
        }

        return options;
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine(
            """
            Axiom.McpGuard doctor

            Usage:
              Axiom.McpGuard doctor --pin <path> [options]

            Options:
              --pin <path>       Pin file to inspect
              --server <path>    MCP server executable (default: from the pin file)
              --evidence <path>  Evidence JSONL path to check
              --config <path>    MCP client config file to inspect
              --expect <text>    Wrapper text expected in --config (default: Axiom.McpGuard)
              --chain <path>     Verify the evidence chain sidecar
              --chain-key <path> HMAC key for --chain (default: <evidence>.key)
              --axiom-pipe <name> Axiom pipe name (default: Axiom.Service.v1)
              --skip-axiom       Do not probe the Axiom service
              --help             Print this help

            Exit code 0 means no failures. Axiom being unavailable is a warning: Lite mode still works.
            """);
    }
}
