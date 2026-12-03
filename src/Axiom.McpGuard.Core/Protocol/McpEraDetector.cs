// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using Axiom.McpGuard.Core.JsonRpc;

namespace Axiom.McpGuard.Core.Protocol;

/// <summary>
/// Passive era detection. The proxy never sends an unsolicited server/discover probe; it observes
/// the first client frame (initialize = legacy; server/discover or _meta = modern).
/// </summary>
public sealed class McpEraDetector
{
    private int _era = (int)McpEra.Unknown;

    public McpEra Era => (McpEra)Volatile.Read(ref _era);

    public McpEra ObserveClient(JsonElement root)
    {
        var current = Era;
        if (current != McpEra.Unknown)
        {
            return current;
        }

        var method = JsonRpcMessage.GetMethod(root);
        if (string.Equals(method, McpMethods.Initialize, StringComparison.Ordinal))
        {
            return SetEra(McpEra.Legacy);
        }

        if (string.Equals(method, McpMethods.ServerDiscover, StringComparison.Ordinal))
        {
            return SetEra(McpEra.Modern);
        }

        if (JsonRpcMessage.GetParams(root) is { } parameters &&
            parameters.ValueKind == JsonValueKind.Object &&
            parameters.TryGetProperty("_meta", out var meta) &&
            meta.ValueKind == JsonValueKind.Object &&
            meta.TryGetProperty(McpMetaKeys.ProtocolVersion, out _))
        {
            return SetEra(McpEra.Modern);
        }

        return Era;
    }

    public McpEra ObserveServer(JsonElement root)
    {
        var current = Era;
        if (current != McpEra.Unknown)
        {
            return current;
        }

        if (JsonRpcMessage.GetResult(root) is { } result && result.ValueKind == JsonValueKind.Object)
        {
            if (result.TryGetProperty("resultType", out _))
            {
                return SetEra(McpEra.Modern);
            }

            if (result.TryGetProperty("_meta", out var meta) &&
                meta.ValueKind == JsonValueKind.Object &&
                meta.TryGetProperty(McpMetaKeys.ServerInfo, out _))
            {
                return SetEra(McpEra.Modern);
            }

            if (result.TryGetProperty("protocolVersion", out _))
            {
                return SetEra(McpEra.Legacy);
            }
        }

        return Era;
    }

    private McpEra SetEra(McpEra detected)
    {
        Interlocked.CompareExchange(ref _era, (int)detected, (int)McpEra.Unknown);
        return Era;
    }
}
