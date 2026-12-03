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
    public McpEra Era { get; private set; } = McpEra.Unknown;

    public McpEra ObserveClient(JsonElement root)
    {
        if (Era != McpEra.Unknown)
        {
            return Era;
        }

        var method = JsonRpcMessage.GetMethod(root);
        if (string.Equals(method, McpMethods.Initialize, StringComparison.Ordinal))
        {
            Era = McpEra.Legacy;
            return Era;
        }

        if (string.Equals(method, McpMethods.ServerDiscover, StringComparison.Ordinal))
        {
            Era = McpEra.Modern;
            return Era;
        }

        if (JsonRpcMessage.GetParams(root) is { } parameters &&
            parameters.ValueKind == JsonValueKind.Object &&
            parameters.TryGetProperty("_meta", out var meta) &&
            meta.ValueKind == JsonValueKind.Object &&
            meta.TryGetProperty(McpMetaKeys.ProtocolVersion, out _))
        {
            Era = McpEra.Modern;
            return Era;
        }

        return Era;
    }

    public McpEra ObserveServer(JsonElement root)
    {
        if (Era != McpEra.Unknown)
        {
            return Era;
        }

        if (JsonRpcMessage.GetResult(root) is { } result && result.ValueKind == JsonValueKind.Object)
        {
            if (result.TryGetProperty("resultType", out _))
            {
                Era = McpEra.Modern;
                return Era;
            }

            if (result.TryGetProperty("_meta", out var meta) &&
                meta.ValueKind == JsonValueKind.Object &&
                meta.TryGetProperty(McpMetaKeys.ServerInfo, out _))
            {
                Era = McpEra.Modern;
                return Era;
            }

            if (result.TryGetProperty("protocolVersion", out _))
            {
                Era = McpEra.Legacy;
                return Era;
            }
        }

        return Era;
    }
}
