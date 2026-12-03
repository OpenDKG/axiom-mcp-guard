// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text.Json;

namespace Axiom.McpGuard.Core.JsonRpc;

public static class JsonRpcMessage
{
    public static JsonDocument Parse(string line) => JsonDocument.Parse(line);

    public static string? GetMethod(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        root.TryGetProperty("method", out var method) &&
        method.ValueKind == JsonValueKind.String
            ? method.GetString()
            : null;

    public static JsonElement? GetParams(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        root.TryGetProperty("params", out var parameters)
            ? parameters
            : null;

    public static JsonElement? GetResult(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        root.TryGetProperty("result", out var result)
            ? result
            : null;

    public static JsonElement? GetError(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        root.TryGetProperty("error", out var error)
            ? error
            : null;

    public static bool TryGetId(JsonElement root, out JsonElement id)
    {
        if (root.ValueKind == JsonValueKind.Object &&
            root.TryGetProperty("id", out id) &&
            id.ValueKind is not JsonValueKind.Undefined)
        {
            return true;
        }

        id = default;
        return false;
    }

    public static string? GetIdRaw(JsonElement root) =>
        TryGetId(root, out var id) ? id.GetRawText() : null;

    public static string? GetCanonicalId(JsonElement root)
    {
        if (!TryGetId(root, out var id))
        {
            return null;
        }

        return id.ValueKind switch
        {
            JsonValueKind.String => "s:" + (id.GetString() ?? string.Empty),
            JsonValueKind.Number => "n:" + CanonicalizeNumber(id),
            JsonValueKind.Null => "null",
            _ => "r:" + id.GetRawText(),
        };
    }

    private static string CanonicalizeNumber(JsonElement id)
    {
        if (id.TryGetDecimal(out var dec))
        {
            if (dec == 0m)
            {
                return "0";
            }

            var text = dec.ToString(CultureInfo.InvariantCulture);
            if (text.Contains('.', StringComparison.Ordinal))
            {
                text = text.TrimEnd('0').TrimEnd('.');
            }

            return text;
        }

        if (id.TryGetDouble(out var dbl))
        {
            return dbl == 0d ? "0" : dbl.ToString("G17", CultureInfo.InvariantCulture);
        }

        return id.GetRawText();
    }

    public static bool IsRequest(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        root.TryGetProperty("method", out _) &&
        root.TryGetProperty("id", out _);

    public static bool IsNotification(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        root.TryGetProperty("method", out _) &&
        !root.TryGetProperty("id", out _);

    public static bool IsResponse(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object &&
        !root.TryGetProperty("method", out _) &&
        root.TryGetProperty("id", out _);

    public static string CreateErrorResponse(string? idJson, int code, string message, string? dataJson = null)
    {
        var id = idJson ?? "null";
        var data = dataJson is null ? string.Empty : $",\"data\":{dataJson}";
        return $"{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":\"{JsonCanonicalizer.Escape(message)}\"{data}}}}}";
    }

    public static string CreateGuardError(string? idJson, string ruleId, string message, string mode, string serverId, string tool)
    {
        var data =
            $"{{\"ruleIds\":[\"{JsonCanonicalizer.Escape(ruleId)}\"],\"severity\":\"critical\"," +
            $"\"mode\":\"{JsonCanonicalizer.Escape(mode)}\",\"serverId\":\"{JsonCanonicalizer.Escape(serverId)}\"," +
            $"\"tool\":\"{JsonCanonicalizer.Escape(tool)}\"}}";
        return CreateErrorResponse(idJson, -32001, message, data);
    }
}
