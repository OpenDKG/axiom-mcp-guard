// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Enforcement;
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;
using Axiom.McpGuard.Core.Pinning;
using Axiom.McpGuard.Core.Proxy;

namespace Axiom.McpGuard;

internal static class Program
{
    private const string Version = "0.1.0-phase0";

    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0)
        {
            PrintUsage();
            return 2;
        }

        if (string.Equals(args[0], "pins", StringComparison.Ordinal))
        {
            return PinCommands.Run(args[1..]);
        }

        if (string.Equals(args[0], "doctor", StringComparison.Ordinal))
        {
            return await DoctorCommand.RunAsync(args[1..]).ConfigureAwait(false);
        }

        if (string.Equals(args[0], "benchmark", StringComparison.Ordinal))
        {
            return BenchmarkCommand.Run(args[1..]);
        }

        if (string.Equals(args[0], "evidence", StringComparison.Ordinal))
        {
            return EvidenceCommands.Run(args[1..]);
        }

        var separator = Array.IndexOf(args, "--");
        var beforeSeparator = separator >= 0 ? args[..separator] : args;

        if (beforeSeparator.Contains("--help", StringComparer.Ordinal) ||
            beforeSeparator.Contains("-h", StringComparer.Ordinal))
        {
            PrintUsage();
            return 0;
        }

        if (beforeSeparator.Contains("--version", StringComparer.Ordinal))
        {
            Console.WriteLine($"Axiom.McpGuard {Version}");
            return 0;
        }

        if (separator < 0 || separator == args.Length - 1)
        {
            Console.Error.WriteLine("Axiom.McpGuard: the real MCP server must follow `--`.");
            PrintUsage();
            return 2;
        }

        var optionArgs = args[..separator];
        var serverArgs = args[(separator + 1)..];

        string? serverId = null;
        string? pinPath = null;
        string? evidencePath = null;
        var cwd = Environment.CurrentDirectory;
        var sessionId = string.Empty;
        var auditOnly = false;
        var failClosed = true;
        var trustOnFirstUse = false;
        var useAxiomIpc = false;
        var evidenceChain = false;
        string? evidenceKeyPath = null;
        var axiomPipe = IpcPipe.Name;
        var protectedPatterns = new List<string>();

        try
        {
            for (var index = 0; index < optionArgs.Length; index++)
            {
                var option = optionArgs[index];
                switch (option)
                {
                    case "--server-id":
                        serverId = Next(optionArgs, ref index, option);
                        break;
                    case "--pin":
                        pinPath = Next(optionArgs, ref index, option);
                        break;
                    case "--evidence":
                        evidencePath = Next(optionArgs, ref index, option);
                        break;
                    case "--cwd":
                        cwd = Next(optionArgs, ref index, option);
                        break;
                    case "--session":
                        sessionId = Next(optionArgs, ref index, option);
                        break;
                    case "--protected":
                        protectedPatterns.Add(Next(optionArgs, ref index, option));
                        break;
                    case "--audit":
                        auditOnly = true;
                        break;
                    case "--fail-open":
                        failClosed = false;
                        break;
                    case "--fail-closed":
                        failClosed = true;
                        break;
                    case "--trust-on-first-use":
                        trustOnFirstUse = true;
                        break;
                    case "--axiom-ipc":
                        useAxiomIpc = true;
                        break;
                    case "--axiom-pipe":
                        axiomPipe = Next(optionArgs, ref index, option);
                        break;
                    case "--evidence-chain":
                        evidenceChain = true;
                        break;
                    case "--evidence-key":
                        evidenceKeyPath = Next(optionArgs, ref index, option);
                        evidenceChain = true;
                        break;
                    default:
                        Console.Error.WriteLine($"Axiom.McpGuard: unknown option `{option}`.");
                        PrintUsage();
                        return 2;
                }
            }
        }
        catch (ArgumentException exception)
        {
            Console.Error.WriteLine($"Axiom.McpGuard: {exception.Message}");
            PrintUsage();
            return 2;
        }

        if (string.IsNullOrWhiteSpace(serverId))
        {
            Console.Error.WriteLine("Axiom.McpGuard: --server-id is required.");
            return 2;
        }

        var executable = serverArgs[0];
        var serverArguments = serverArgs[1..];
        var resolvedPin = pinPath ?? Path.Combine("pins", $"{Sanitize(serverId)}.json");
        var resolvedEvidence = evidencePath ?? Path.Combine(Environment.CurrentDirectory, "agent-evidence.jsonl");
        var chainPath = evidenceChain ? resolvedEvidence + ".chain.jsonl" : null;
        var keyPath = evidenceChain ? evidenceKeyPath ?? resolvedEvidence + ".key" : null;

        var options = new ProxyOptions
        {
            ServerId = serverId,
            PinPath = resolvedPin,
            EvidencePath = resolvedEvidence,
            ExecutablePath = executable,
            Arguments = serverArguments,
            Cwd = Path.GetFullPath(cwd),
            AuditOnly = auditOnly,
            FailClosed = failClosed,
            TrustOnFirstUse = trustOnFirstUse,
            EvidenceChainPath = chainPath,
            EvidenceKeyPath = keyPath,
            ProtectedPatterns = protectedPatterns,
            SessionId = sessionId,
            HostVersion = Version,
        };

        using var cancellation = new CancellationTokenSource();
        Console.CancelKeyPress += (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cancellation.Cancel();
        };

        try
        {
            IVerdictProvider verdictProvider = useAxiomIpc
                ? new AxiomIpcVerdictProvider(new AxiomIpcClient(axiomPipe))
                : new LocalVerdictProvider();
            var localPin = new LocalPinVerifier(new PinStore(options.PinPath), options.TrustOnFirstUse);
            IPinVerifier pinVerifier = useAxiomIpc
                ? new AxiomPinVerifier(new AxiomIpcClient(axiomPipe), localPin)
                : localPin;
            var proxy = new McpProxy(options, verdictProvider, pinVerifier);
            return await proxy.RunAsync(cancellation.Token).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Axiom.McpGuard: {exception.Message}");
            return 1;
        }
    }

    private static string Next(string[] args, ref int index, string option)
    {
        index++;
        if (index >= args.Length || string.IsNullOrWhiteSpace(args[index]))
        {
            throw new ArgumentException($"Option `{option}` requires a value.");
        }

        return args[index];
    }

    private static string Sanitize(string value)
    {
        var characters = value.Select(character =>
            char.IsLetterOrDigit(character) || character is '-' or '_' ? character : '_').ToArray();
        return new string(characters);
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine(
            """
            Axiom.McpGuard 0.1.0-phase0

            Usage:
              Axiom.McpGuard --server-id <id> [options] -- <server-executable> [server-args...]

            Options:
              --pin <path>              Pin file (default: pins/<server-id>.json)
              --evidence <path>         Evidence JSONL (default: ./agent-evidence.jsonl)
              --evidence-chain         Add an HMAC-chained sidecar for the evidence
              --evidence-key <path>    HMAC key file (implies --evidence-chain; default: <evidence>.key)
              --cwd <path>              Working directory for the MCP server
              --session <id>            Host session id for evidence
              --protected <glob>        Extra protected path glob (repeatable)
              --audit                   Record only; do not block
              --fail-closed             Block a tool call when the guard cannot judge it (default)
              --fail-open               Allow a tool call when the guard cannot judge it
              --trust-on-first-use      Approve the observed schema and server identity on first run
              --axiom-ipc               Ask Axiom's enforcement.evaluate and mcp.verify_pin over the local named pipe
              --axiom-pipe <name>       Axiom pipe name (default: Axiom.Service.v1)
              --version                 Print the version
              --help                    Print this help

            The proxy speaks newline-delimited JSON-RPC on stdin/stdout. Logs go to stderr.
            """);
    }
}
