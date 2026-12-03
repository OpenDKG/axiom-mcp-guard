// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Diagnostics;

namespace Axiom.McpGuard.Tests;

public sealed class ConfigInspectorTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "axiom-mcpguard-config", Guid.NewGuid().ToString("N"));

    [Fact]
    public void FindsTheWrapperInAConfig()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "mcp.json");
        File.WriteAllText(path, """{"command":"C:\\Tools\\Axiom.McpGuard.exe"}""");

        var result = ConfigInspector.Inspect(path, "Axiom.McpGuard");

        Assert.True(result.Exists);
        Assert.True(result.Readable);
        Assert.True(result.ContainsExpected);
    }

    [Fact]
    public void DetectsAConfigWithoutTheWrapper()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "mcp.json");
        File.WriteAllText(path, """{"command":"C:\\Tools\\real-server.exe"}""");

        var result = ConfigInspector.Inspect(path, "Axiom.McpGuard");

        Assert.True(result.Exists);
        Assert.True(result.Readable);
        Assert.False(result.ContainsExpected);
    }

    [Fact]
    public void DetectsAMissingConfig()
    {
        var result = ConfigInspector.Inspect(Path.Combine(_root, "missing.json"), "Axiom.McpGuard");

        Assert.False(result.Exists);
        Assert.False(result.ContainsExpected);
    }

    [Fact]
    public void RefusesAnOversizedConfig()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "large.json");
        File.WriteAllText(path, new string('a', 128));

        var result = ConfigInspector.Inspect(path, "Axiom.McpGuard", maxBytes: 32);

        Assert.True(result.Exists);
        Assert.False(result.Readable);
        Assert.Contains("too large", result.Detail, StringComparison.OrdinalIgnoreCase);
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
