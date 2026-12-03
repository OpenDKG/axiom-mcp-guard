// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Protocol;

public enum McpEra
{
    Unknown,
    Legacy,
    Modern,
}

public static class McpMethods
{
    public const string Initialize = "initialize";
    public const string Initialized = "notifications/initialized";
    public const string ServerDiscover = "server/discover";
    public const string ToolsList = "tools/list";
    public const string ToolsCall = "tools/call";
    public const string ResourcesRead = "resources/read";
    public const string PromptsGet = "prompts/get";
    public const string SubscriptionsListen = "subscriptions/listen";
    public const string TasksGet = "tasks/get";
    public const string TasksUpdate = "tasks/update";
    public const string ToolsListChanged = "notifications/tools/list_changed";
    public const string Progress = "notifications/progress";
    public const string Cancelled = "notifications/cancelled";
    public const string Message = "notifications/message";
}

public static class McpMetaKeys
{
    public const string ProtocolVersion = "io.modelcontextprotocol/protocolVersion";
    public const string ClientCapabilities = "io.modelcontextprotocol/clientCapabilities";
    public const string ClientInfo = "io.modelcontextprotocol/clientInfo";
    public const string ServerInfo = "io.modelcontextprotocol/serverInfo";
    public const string SubscriptionId = "io.modelcontextprotocol/subscriptionId";
    public const string LogLevel = "io.modelcontextprotocol/logLevel";
}

public static class McpErrorCodes
{
    public const int GuardBlocked = -32001;
    public const int HeaderMismatch = -32020;
    public const int MissingRequiredClientCapability = -32021;
    public const int UnsupportedProtocolVersion = -32022;
}
