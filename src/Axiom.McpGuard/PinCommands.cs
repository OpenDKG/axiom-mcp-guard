// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Pinning;

namespace Axiom.McpGuard;

/// <summary>
/// Local pin management for Lite mode. It never talks to a model or an MCP server; it only edits
/// the pin file the proxy already uses.
/// </summary>
internal static class PinCommands
{
    public static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }

        var command = args[0];
        var options = Parse(args[1..]);
        if (!options.TryGetValue("pin", out var pinPath) || string.IsNullOrWhiteSpace(pinPath))
        {
            Console.Error.WriteLine("Axiom.McpGuard pins: --pin <path> is required.");
            return 2;
        }

        var store = new PinStore(pinPath);
        try
        {
            return command switch
            {
                "list" => List(store),
                "pending" => Pending(store),
                "approve" => Approve(store, options),
                "approve-hash" => ApproveHash(store, options),
                "reject" => Reject(store, options),
                _ => Unknown(command),
            };
        }
        catch (Exception exception) when (exception is InvalidOperationException or ArgumentException)
        {
            Console.Error.WriteLine($"Axiom.McpGuard pins: {exception.Message}");
            return 1;
        }
    }

    private static int List(PinStore store)
    {
        var file = store.Load();
        if (file is null)
        {
            Console.WriteLine("No pin file exists.");
            return 0;
        }

        var server = file.Server;
        Console.WriteLine($"Server:       {server.Identity.ServerId}");
        Console.WriteLine($"Executable:   {server.Identity.ExecutablePath}");
        Console.WriteLine($"Executable:   {server.Identity.ExecutableSha256}");
        Console.WriteLine($"Args:         {server.Identity.ArgsSha256}");
        Console.WriteLine($"CWD:          {server.Identity.Cwd}");
        Console.WriteLine($"Era:          {server.Identity.ProtocolEra}");
        Console.WriteLine();
        Console.WriteLine("Approved tools:");
        if (server.Tools.Count == 0)
        {
            Console.WriteLine("  (none)");
        }
        else
        {
            foreach (var pin in server.Tools.OrderBy(pin => pin.Name, StringComparer.Ordinal))
            {
                Console.WriteLine($"  {pin.Name}  {pin.DefinitionSha256}  {pin.ApprovedAt:O}  {pin.ApprovedBy}");
            }
        }

        Console.WriteLine();
        Console.WriteLine("Pending tools:");
        var pending = server.PendingTools ?? [];
        if (pending.Count == 0)
        {
            Console.WriteLine("  (none)");
        }
        else
        {
            foreach (var pin in pending.OrderBy(pin => pin.Name, StringComparer.Ordinal))
            {
                Console.WriteLine($"  {pin.Name}  {pin.DefinitionSha256}  observed {pin.ApprovedAt:O}");
            }
        }

        return 0;
    }

    private static int Pending(PinStore store)
    {
        var pending = store.ListPending();
        if (pending.Count == 0)
        {
            Console.WriteLine("No pending tools.");
            return 0;
        }

        foreach (var pin in pending.OrderBy(pin => pin.Name, StringComparer.Ordinal))
        {
            Console.WriteLine($"{pin.Name}  {pin.DefinitionSha256}");
        }

        return 0;
    }

    private static int Approve(PinStore store, Dictionary<string, string> options)
    {
        var tool = RequireTool(options);
        var approved = store.ApprovePending(tool);
        Console.WriteLine($"Approved {approved.Name}  {approved.DefinitionSha256}");
        return 0;
    }

    private static int ApproveHash(PinStore store, Dictionary<string, string> options)
    {
        var tool = RequireTool(options);
        if (!options.TryGetValue("hash", out var hash) || string.IsNullOrWhiteSpace(hash))
        {
            Console.Error.WriteLine("Axiom.McpGuard pins approve-hash: --hash <sha256> is required.");
            return 2;
        }

        store.ApproveTool(tool, hash);
        Console.WriteLine($"Approved {tool}  {hash}");
        return 0;
    }

    private static int Reject(PinStore store, Dictionary<string, string> options)
    {
        var tool = RequireTool(options);
        if (!store.RejectPending(tool))
        {
            Console.Error.WriteLine($"Axiom.McpGuard pins reject: no pending tool named '{tool}'.");
            return 1;
        }

        Console.WriteLine($"Rejected pending tool {tool}");
        return 0;
    }

    private static string RequireTool(Dictionary<string, string> options)
    {
        if (!options.TryGetValue("tool", out var tool) || string.IsNullOrWhiteSpace(tool))
        {
            throw new ArgumentException("--tool <name> is required.");
        }

        return tool;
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

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"Axiom.McpGuard pins: unknown command '{command}'.");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine(
            """
            Axiom.McpGuard pins

            Usage:
              Axiom.McpGuard pins list --pin <path>
              Axiom.McpGuard pins pending --pin <path>
              Axiom.McpGuard pins approve --pin <path> --tool <name>
              Axiom.McpGuard pins approve-hash --pin <path> --tool <name> --hash <sha256>
              Axiom.McpGuard pins reject --pin <path> --tool <name>

            This manages the local Lite-mode pin file. With --axiom-ipc, Axiom's service-owned pin
            store is the source of truth instead.
            """);
    }
}
