// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Text.Json;
using Axiom.McpGuard.Core.Inspection;
using Axiom.McpGuard.Core.JsonRpc;

namespace Axiom.McpGuard;

/// <summary>
/// Connector-only microbenchmark for the inspection hot path. It never starts an MCP server and
/// never touches the network. Results are local measurements, not a clean-VM release benchmark.
/// </summary>
internal static class BenchmarkCommand
{
    public static int Run(string[] args)
    {
        if (args.Length == 0 || args[0] is "help" or "--help" or "-h")
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }

        var options = Parse(args);
        var caseName = options.GetValueOrDefault("case", "large");
        var size = ParseInt(options.GetValueOrDefault("size"), 524_288);
        var iterations = ParseInt(options.GetValueOrDefault("iterations"), caseName == "large" ? 1_000 : 10_000);
        var json = BuildPayload(caseName, size);
        using var document = JsonDocument.Parse(json);
        var inspector = new ArgumentInspector();
        var cwd = Environment.CurrentDirectory;

        for (var warmup = 0; warmup < Math.Min(iterations, 100); warmup++)
        {
            _ = inspector.Inspect(document.RootElement, cwd);
        }

        var samples = new double[iterations];
        for (var index = 0; index < iterations; index++)
        {
            var started = Stopwatch.GetTimestamp();
            _ = inspector.Inspect(document.RootElement, cwd);
            samples[index] = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        }

        Array.Sort(samples);
        var p50 = Percentile(samples, 0.50);
        var p95 = Percentile(samples, 0.95);
        var p99 = Percentile(samples, 0.99);
        var max = samples[^1];
        var min = samples[0];
        var mean = samples.Average();

        if (options.ContainsKey("json"))
        {
            Console.WriteLine(
                $"{{\"case\":\"{JsonCanonicalizer.Escape(caseName)}\",\"bytes\":{json.Length}," +
                $"\"iterations\":{iterations},\"minMs\":{min:F3},\"meanMs\":{mean:F3},\"p50Ms\":{p50:F3}," +
                $"\"p95Ms\":{p95:F3},\"p99Ms\":{p99:F3},\"maxMs\":{max:F3}}}");
        }
        else
        {
            Console.WriteLine($"case={caseName} payload={json.Length} bytes iterations={iterations}");
            Console.WriteLine($"min={min:F3} ms  mean={mean:F3} ms  p50={p50:F3} ms  p95={p95:F3} ms  p99={p99:F3} ms  max={max:F3} ms");
        }

        return 0;
    }

    private static string BuildPayload(string caseName, int size)
    {
        var text = new string('a', Math.Max(0, size));
        var path = Path.Combine(Environment.CurrentDirectory, "notes.txt");
        return caseName switch
        {
            "path" => $"{{\"path\":\"{JsonCanonicalizer.Escape(path)}\"}}",
            "secret" => $"{{\"text\":\"AKIA7Q2X4M6P8R2T4V6W\",\"body\":\"{text}\"}}",
            "shell" => $"{{\"command\":\"{JsonCanonicalizer.Escape(string.Concat("rm ", "-rf /"))}\"}}",
            _ => $"{{\"path\":\"{JsonCanonicalizer.Escape(path)}\",\"text\":\"{text}\"}}",
        };
    }

    private static double Percentile(double[] sorted, double percentile)
    {
        if (sorted.Length == 0)
        {
            return 0;
        }

        var index = (int)Math.Ceiling(percentile * sorted.Length) - 1;
        return sorted[Math.Clamp(index, 0, sorted.Length - 1)];
    }

    private static int ParseInt(string? value, int fallback) =>
        int.TryParse(value, out var parsed) && parsed > 0 ? parsed : fallback;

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
            Axiom.McpGuard benchmark

            Usage:
              Axiom.McpGuard benchmark [options]

            Options:
              --case <large|path|secret|shell>  Payload shape (default: large)
              --size <bytes>                    Text size for large/secret cases (default: 524288)
              --iterations <n>                  Samples (default: 1000 large, 10000 small)
              --json                            Machine-readable output
              --help                            Print this help

            This measures ArgumentInspector only. It is a local microbenchmark, not a clean-VM
            release benchmark.
            """);
    }
}
