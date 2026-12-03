// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Audit;

namespace Axiom.McpGuard;

internal static class EvidenceCommands
{
    public static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }

        var options = Parse(args[1..]);
        switch (args[0])
        {
            case "verify":
                return Verify(options);
            case "keygen":
                return Keygen(options);
            default:
                Console.Error.WriteLine($"Axiom.McpGuard evidence: unknown command '{args[0]}'.");
                PrintUsage();
                return 2;
        }
    }

    private static int Verify(Dictionary<string, string> options)
    {
        if (!options.TryGetValue("evidence", out var evidence) ||
            !options.TryGetValue("chain", out var chain) ||
            !options.TryGetValue("key", out var keyPath))
        {
            Console.Error.WriteLine("Axiom.McpGuard evidence verify: --evidence, --chain and --key are required.");
            return 2;
        }

        try
        {
            var key = File.ReadAllBytes(Path.GetFullPath(keyPath));
            var result = EvidenceChain.Verify(evidence, chain, key);
            if (result.Valid)
            {
                Console.WriteLine($"Evidence chain: OK ({result.Entries} entries)");
                return 0;
            }

            Console.Error.WriteLine($"Evidence chain: FAIL ({result.Error})");
            return 1;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Console.Error.WriteLine($"Axiom.McpGuard evidence verify: {exception.Message}");
            return 1;
        }
    }

    private static int Keygen(Dictionary<string, string> options)
    {
        if (!options.TryGetValue("key", out var keyPath))
        {
            Console.Error.WriteLine("Axiom.McpGuard evidence keygen: --key <path> is required.");
            return 2;
        }

        var key = EvidenceKeyStore.LoadOrCreate(keyPath);
        Console.WriteLine($"Evidence key: {Path.GetFullPath(keyPath)} ({key.Length} bytes)");
        return 0;
    }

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
            Axiom.McpGuard evidence

            Usage:
              Axiom.McpGuard evidence verify --evidence <path> --chain <path> --key <path>
              Axiom.McpGuard evidence keygen --key <path>

            The chain is written only when the proxy runs with --evidence-chain or --evidence-key.
            """);
    }
}
