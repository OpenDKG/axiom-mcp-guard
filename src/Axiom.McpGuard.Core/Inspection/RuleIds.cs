// SPDX-License-Identifier: GPL-3.0-or-later
namespace Axiom.McpGuard.Core.Inspection;

public static class RuleIds
{
    public const string ProtectedPath = "PATH-001";
    public const string SeedPhrase = "SECRET-BIP39";
    public const string AwsKey = "SECRET-AWS";
    public const string GitHubToken = "SECRET-GITHUB";
    public const string ProviderKey = "SECRET-PROVIDER";
    public const string PrivateKey = "SECRET-PRIVATE-KEY";
    public const string Authorization = "SECRET-AUTH";
    public const string UrlUserInfo = "SECRET-URL-USERINFO";
    public const string CurlUser = "SECRET-CURL-USER";
    public const string DestructiveShell = "SHELL-DESTRUCTIVE";
    public const string RemoteScriptPipe = "SHELL-REMOTE-PIPE";
    public const string EncodedPowerShell = "SHELL-ENCODED-PS";
    public const string MetadataEndpoint = "NET-METADATA";
    public const string PromptInjection = "INJECTION-001";
    public const string MrtrCredentialPhish = "MRTR-CREDENTIAL-PHISH";
    public const string MrtrInjection = "MRTR-INJECTION";
    public const string TaskResult = "TASK-RESULT";
    public const string ResultOversized = "RESULT-OVERSIZED";
    public const string MrtrRoots = "MRTR-ROOTS";
    public const string PinMissing = "PIN-MISSING";
    public const string PinChanged = "PIN-CHANGED";
    public const string PinServerChanged = "PIN-SERVER-CHANGED";
    public const string GuardError = "GUARD-ERROR";
}
