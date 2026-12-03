// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using Axiom.McpGuard.Core.Audit;
using Axiom.McpGuard.Core.Enforcement;
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;
using Axiom.McpGuard.Core.Inspection;
using Axiom.McpGuard.Core.JsonRpc;
using Axiom.McpGuard.Core.Pinning;
using Axiom.McpGuard.Core.Protocol;

namespace Axiom.McpGuard.Core.Proxy;

/// <summary>
/// Transparent MCP stdio proxy with passive era detection, full tool-definition pinning, argument
/// and result inspection, MRTR/task inspection and an optional Axiom enforcement verdict.
/// </summary>
public sealed class McpProxy
{
    private readonly ProxyOptions _options;
    private readonly IVerdictProvider _verdictProvider;
    private readonly IPinVerifier _pinVerifier;
    private readonly EvidenceWriter _evidence;
    private readonly PathCanonicalizer _paths;
    private readonly ArgumentInspector _arguments;
    private readonly ResultInspector _results;
    private readonly MrtrInspector _mrtr;
    private readonly TaskInspector _tasks;
    private readonly McpEraDetector _era = new();
    private readonly string _serverExecutableHash;
    private readonly ConcurrentDictionary<string, PendingCall> _pending = new(StringComparer.Ordinal);
    private readonly object _pinGate = new();
    private readonly List<ToolDefinition> _accumulatedTools = [];
    private Dictionary<string, ToolDefinition> _toolDefinitions = new(StringComparer.Ordinal);
    private PinEvaluation? _lastPinEvaluation;
    private bool _pinDirty;
    private int _pinRevision;

    public McpProxy(
        ProxyOptions options,
        IVerdictProvider? verdictProvider = null,
        IPinVerifier? pinVerifier = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _verdictProvider = verdictProvider ?? new AxiomIpcVerdictProvider();
        _pinVerifier = pinVerifier
            ?? new LocalPinVerifier(new PinStore(options.PinPath), options.TrustOnFirstUse);
        if (options.EvidenceChainPath is null)
        {
            _evidence = new EvidenceWriter(options.EvidencePath);
        }
        else
        {
            var keyPath = options.EvidenceKeyPath ?? options.EvidencePath + ".key";
            var key = EvidenceKeyStore.LoadOrCreate(keyPath);
            _evidence = new EvidenceWriter(options.EvidencePath, options.EvidenceChainPath, key);
        }
        _paths = new PathCanonicalizer(options.ProtectedPatterns);
        _arguments = new ArgumentInspector(_paths);
        _results = new ResultInspector();
        _mrtr = new MrtrInspector(_arguments);
        _tasks = new TaskInspector(_results, _mrtr);
        _serverExecutableHash = File.Exists(options.ExecutablePath)
            ? Hashing.Sha256File(options.ExecutablePath)
            : Hashing.Sha256Hex(options.ExecutablePath);
    }

    public async Task<int> RunAsync(CancellationToken cancellationToken = default)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        await using var child = ChildProcessHost.Start(
            _options.ExecutablePath,
            _options.Arguments,
            _options.Cwd);

        using var client = new JsonRpcFramer(Console.OpenStandardInput(), Console.OpenStandardOutput());
        using var serverReader = new JsonRpcFramer(child.StandardOutput, Stream.Null);
        using var serverWriter = new JsonRpcFramer(Stream.Null, child.StandardInput);

        Console.Error.WriteLine(
            $"Axiom MCP Guard: server={_options.ServerId} mode={(_options.AuditOnly ? "audit" : "enforce")} " +
            $"fail={(_options.FailClosed ? "closed" : "open")}");

        var clientTask = PumpClientAsync(client, serverWriter, linked.Token);
        var serverTask = PumpServerAsync(serverReader, client, child, linked.Token);
        var stderrTask = PumpStderrAsync(child, linked.Token);

        var first = await Task.WhenAny(clientTask, serverTask).ConfigureAwait(false);
        child.CloseInput();
        linked.Cancel();

        await IgnoreCancellationAsync(first).ConfigureAwait(false);
        var allTasks = Task.WhenAll(
            IgnoreCancellationAsync(clientTask),
            IgnoreCancellationAsync(serverTask),
            IgnoreCancellationAsync(stderrTask));
        var completed = await Task.WhenAny(allTasks, Task.Delay(TimeSpan.FromSeconds(2), CancellationToken.None)).ConfigureAwait(false);
        if (completed != allTasks)
        {
            child.TryKillTree();
            await Task.WhenAny(allTasks, Task.Delay(TimeSpan.FromSeconds(1), CancellationToken.None)).ConfigureAwait(false);
        }
        else if (!child.HasExited)
        {
            child.TryKillTree();
        }

        return child.HasExited ? child.ExitCode : 0;
    }

    private async Task PumpClientAsync(
        JsonRpcFramer client,
        JsonRpcFramer server,
        CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await client.ReadLineAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (JsonRpcFrameTooLargeException)
            {
                await client.WriteLineAsync(
                    JsonRpcMessage.CreateErrorResponse(null, -32001, "JSON-RPC frame exceeded the guard limit."),
                    cancellationToken).ConfigureAwait(false);
                return;
            }

            if (line is null)
            {
                return;
            }

            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(line);
            }
            catch (JsonException)
            {
                await client.WriteLineAsync(
                    JsonRpcMessage.CreateErrorResponse(null, -32700, "Parse error"),
                    cancellationToken).ConfigureAwait(false);
                continue;
            }

            using (document)
            {
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    await client.WriteLineAsync(
                        JsonRpcMessage.CreateErrorResponse(
                            null,
                            -32600,
                            "Invalid Request: JSON-RPC batches and non-object frames are not supported."),
                        cancellationToken).ConfigureAwait(false);
                    continue;
                }

                var canonicalId = JsonRpcMessage.GetCanonicalId(root);
                if (canonicalId is not null && _pending.ContainsKey(canonicalId))
                {
                    await client.WriteLineAsync(
                        JsonRpcMessage.CreateErrorResponse(
                            JsonRpcMessage.GetIdRaw(root),
                            -32600,
                            "Invalid Request: duplicate in-flight JSON-RPC request id."),
                        cancellationToken).ConfigureAwait(false);
                    continue;
                }

                _era.ObserveClient(root);
                var method = JsonRpcMessage.GetMethod(root);
                if (string.Equals(method, McpMethods.ToolsCall, StringComparison.Ordinal))
                {
                    var allow = await InspectToolCallAsync(root, canonicalId, client, cancellationToken).ConfigureAwait(false);
                    if (!allow)
                    {
                        continue;
                    }
                }
                else if (string.Equals(method, McpMethods.TasksUpdate, StringComparison.Ordinal))
                {
                    var allow = await InspectTaskUpdateAsync(root, client, cancellationToken).ConfigureAwait(false);
                    if (!allow)
                    {
                        continue;
                    }

                    if (canonicalId is not null)
                    {
                        _pending.TryAdd(canonicalId, new PendingCall(McpMethods.TasksUpdate, "tasks/update", Stopwatch.GetTimestamp()));
                    }
                }
                else if (canonicalId is not null &&
                         method is McpMethods.ToolsList or McpMethods.ResourcesRead or McpMethods.PromptsGet
                             or McpMethods.TasksGet or McpMethods.SubscriptionsListen)
                {
                    _pending.TryAdd(
                        canonicalId,
                        new PendingCall(
                            method ?? string.Empty,
                            GetToolName(root),
                            Stopwatch.GetTimestamp(),
                            HasCursor(root)));
                }
                else if (canonicalId is not null &&
                         string.Equals(method, McpMethods.ServerDiscover, StringComparison.Ordinal))
                {
                    _pending.TryAdd(canonicalId, new PendingCall(method ?? string.Empty, string.Empty, Stopwatch.GetTimestamp()));
                }

                await server.WriteLineAsync(line, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task<bool> InspectToolCallAsync(
        JsonElement root,
        string? canonicalId,
        JsonRpcFramer client,
        CancellationToken cancellationToken)
    {
        var id = JsonRpcMessage.GetIdRaw(root);
        var tool = GetToolName(root);
        var arguments = GetArguments(root);
        var (pin, schemaHash, pinRevision) = EvaluatePinSnapshot(tool);
        var inspection = _arguments.Inspect(arguments, _options.Cwd);
        if (JsonRpcMessage.GetParams(root) is { } callParameters &&
            callParameters.ValueKind == JsonValueKind.Object &&
            (callParameters.TryGetProperty("inputResponses", out _) ||
             callParameters.TryGetProperty("requestState", out _)))
        {
            inspection = inspection.Concat(_mrtr.InspectRetry(callParameters, _options.Cwd));
        }
        var target = TargetExtractor.Extract(arguments, tool);
        var context = new ToolCallContext(
            _options.ServerId,
            tool,
            target,
            ToolDefinitionHasher.HashArguments(arguments),
            schemaHash,
            _options.ExecutablePath,
            _serverExecutableHash,
            _era.Era.ToString().ToLowerInvariant(),
            pinRevision,
            _options.SessionId,
            arguments,
            inspection,
            pin);

        var started = Stopwatch.GetTimestamp();
        GuardVerdict verdict;
        try
        {
            verdict = await _verdictProvider.EvaluateAsync(context, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            verdict = GuardVerdict.Unavailable("guard", exception.Message);
        }

        var shouldBlock = verdict.Decision == GuardDecision.Block ||
                          (verdict.Decision == GuardDecision.Unavailable && _options.FailClosed);
        var decision = shouldBlock ? "block" : verdict.Decision.ToString().ToLowerInvariant();
        var duration = ElapsedMilliseconds(started);
        WriteEvidence(
            "MCP_TOOL_CALL",
            tool,
            decision,
            shouldBlock && _options.AuditOnly ? "would_block" : shouldBlock ? "blocked" : "allowed",
            duration,
            verdict.RuleId,
            id,
            schemaHash);

        if (shouldBlock && !_options.AuditOnly)
        {
            var message = string.IsNullOrWhiteSpace(verdict.Reason)
                ? "Axiom MCP Guard blocked this tool call."
                : $"Axiom MCP Guard blocked this tool call: {verdict.RuleId} ({verdict.Reason}).";
            await client.WriteLineAsync(
                JsonRpcMessage.CreateGuardError(id, verdict.RuleId, message, "enforce", _options.ServerId, tool),
                cancellationToken).ConfigureAwait(false);
            return false;
        }

        if (canonicalId is not null)
        {
            _pending.TryAdd(canonicalId, new PendingCall(McpMethods.ToolsCall, tool, started));
        }

        return true;
    }

    private async Task<bool> InspectTaskUpdateAsync(
        JsonElement root,
        JsonRpcFramer client,
        CancellationToken cancellationToken)
    {
        var id = JsonRpcMessage.GetIdRaw(root);
        var parameters = JsonRpcMessage.GetParams(root) ?? default;
        var inspection = _tasks.InspectUpdate(parameters, _options.Cwd);
        WriteInspection("MCP_TASK_UPDATE", "tasks/update", inspection, 0, string.Empty);
        var blocking = inspection.Findings.FirstOrDefault(finding => finding.Action == FindingAction.Block);
        if (blocking is null || _options.AuditOnly)
        {
            return true;
        }

        await client.WriteLineAsync(
            JsonRpcMessage.CreateGuardError(
                id,
                blocking.RuleId,
                $"Axiom MCP Guard blocked the task update: {blocking.RuleId} ({blocking.Detail}).",
                "enforce",
                _options.ServerId,
                "tasks/update"),
            cancellationToken).ConfigureAwait(false);
        return false;
    }

    private async Task PumpServerAsync(
        JsonRpcFramer server,
        JsonRpcFramer client,
        ChildProcessHost child,
        CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await server.ReadLineAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (JsonRpcFrameTooLargeException)
            {
                await client.WriteLineAsync(
                    JsonRpcMessage.CreateErrorResponse(null, -32001, "The MCP server sent a frame above the guard limit."),
                    cancellationToken).ConfigureAwait(false);
                return;
            }

            if (line is null)
            {
                return;
            }

            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(line);
            }
            catch (JsonException)
            {
                await client.WriteLineAsync(
                    JsonRpcMessage.CreateErrorResponse(null, -32700, "The MCP server returned malformed JSON."),
                    cancellationToken).ConfigureAwait(false);
                return;
            }

            using (document)
            {
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    Console.Error.WriteLine("Axiom MCP Guard: dropped non-object JSON-RPC frame from server.");
                    if (_options.FailClosed && !_options.AuditOnly)
                    {
                        await client.WriteLineAsync(
                            JsonRpcMessage.CreateErrorResponse(
                                null,
                                -32001,
                                "The MCP server sent an unsupported non-object JSON-RPC frame."),
                            cancellationToken).ConfigureAwait(false);
                    }

                    continue;
                }

                _era.ObserveServer(root);

                if (JsonRpcMessage.IsResponse(root))
                {
                    var canonicalId = JsonRpcMessage.GetCanonicalId(root);
                    if (canonicalId is not null && _pending.TryRemove(canonicalId, out var pending))
                    {
                        try
                        {
                            var replacement = await HandleResponseAsync(pending, root, cancellationToken).ConfigureAwait(false);
                            if (replacement is not null)
                            {
                                await client.WriteLineAsync(replacement, cancellationToken).ConfigureAwait(false);
                                continue;
                            }
                        }
                        catch (Exception exception) when (exception is not OperationCanceledException)
                        {
                            Console.Error.WriteLine($"Axiom MCP Guard: response inspection failed: {exception.Message}");
                            if (_options.FailClosed && !_options.AuditOnly)
                            {
                                var rawId = JsonRpcMessage.GetIdRaw(root);
                                await client.WriteLineAsync(
                                    JsonRpcMessage.CreateGuardError(
                                        rawId,
                                        "GUARD-RESPONSE-ERROR",
                                        "Axiom MCP Guard failed to inspect the MCP server response.",
                                        "enforce",
                                        _options.ServerId,
                                        pending.ToolName),
                                    cancellationToken).ConfigureAwait(false);
                                continue;
                            }
                        }
                    }
                }
                else if (JsonRpcMessage.IsNotification(root))
                {
                    HandleNotification(root);
                }

                await client.WriteLineAsync(line, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task<string?> HandleResponseAsync(PendingCall pending, JsonElement root, CancellationToken cancellationToken)
    {
        var result = JsonRpcMessage.GetResult(root);
        if (result is not { } resultValue)
        {
            return null;
        }

        var started = pending.Started;
        switch (pending.Method)
        {
            case McpMethods.ToolsList:
                await HandleToolsListAsync(pending, resultValue, cancellationToken).ConfigureAwait(false);
                return null;
            case McpMethods.ToolsCall:
            {
                InspectionResult inspection;
                string eventType;
                if (resultValue.ValueKind == JsonValueKind.Object &&
                    resultValue.TryGetProperty("resultType", out var resultType) &&
                    resultType.ValueKind == JsonValueKind.String &&
                    string.Equals(resultType.GetString(), "input_required", StringComparison.Ordinal))
                {
                    inspection = _mrtr.InspectInputRequests(
                        resultValue.TryGetProperty("inputRequests", out var requests) ? requests : default,
                        _options.Cwd);
                    eventType = "MCP_MRTR_INPUT_REQUIRED";
                }
                else
                {
                    inspection = _results.Inspect(resultValue, _options.Cwd);
                    eventType = "MCP_RESULT";
                }

                WriteInspection(eventType, pending.ToolName, inspection, ElapsedMilliseconds(started), string.Empty);
                return BlockResultIfNeeded(root, pending.ToolName, inspection);
            }
            case McpMethods.TasksGet:
            case McpMethods.TasksUpdate:
            {
                var inspection = _tasks.InspectGetResult(resultValue, _options.Cwd);
                WriteInspection("MCP_TASK_RESULT", pending.ToolName, inspection, ElapsedMilliseconds(started), string.Empty);
                return BlockResultIfNeeded(root, pending.ToolName, inspection);
            }
            case McpMethods.ResourcesRead:
            case McpMethods.PromptsGet:
            {
                var inspection = _results.Inspect(resultValue, _options.Cwd);
                WriteInspection("MCP_READ_RESULT", pending.ToolName, inspection, ElapsedMilliseconds(started), string.Empty);
                return BlockResultIfNeeded(root, pending.ToolName, inspection);
            }
            case McpMethods.SubscriptionsListen:
            {
                if (HasToolsListChangedSignal(resultValue))
                {
                    InvalidatePin("toolsListChanged");
                }

                return null;
            }
            default:
                return null;
        }
    }

    private string? BlockResultIfNeeded(JsonElement root, string tool, InspectionResult inspection)
    {
        if (_options.AuditOnly)
        {
            return null;
        }

        var blocking = inspection.Findings.FirstOrDefault(finding => finding.Action == FindingAction.Block);
        if (blocking is null)
        {
            return null;
        }

        var id = JsonRpcMessage.GetIdRaw(root);
        return JsonRpcMessage.CreateGuardError(
            id,
            blocking.RuleId,
            $"Axiom MCP Guard blocked this MCP result: {blocking.RuleId} ({blocking.Detail}).",
            "enforce",
            _options.ServerId,
            tool);
    }

    private async Task HandleToolsListAsync(PendingCall pending, JsonElement result, CancellationToken cancellationToken)
    {
        if (result.ValueKind != JsonValueKind.Object ||
            !result.TryGetProperty("tools", out var tools) ||
            tools.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        var pageDefinitions = ToolDefinitionHasher.HashTools(tools);
        var hasNextCursor = result.TryGetProperty("nextCursor", out var nextCursor) &&
                            nextCursor.ValueKind == JsonValueKind.String &&
                            !string.IsNullOrWhiteSpace(nextCursor.GetString());

        ToolDefinition[] definitions;
        lock (_pinGate)
        {
            if (!pending.HasCursor)
            {
                _accumulatedTools.Clear();
            }

            _accumulatedTools.AddRange(pageDefinitions);
            if (hasNextCursor)
            {
                return;
            }

            definitions = _accumulatedTools.ToArray();
            _accumulatedTools.Clear();
        }

        var identity = BuildIdentity();
        var verification = await _pinVerifier.VerifyAsync(identity, definitions, cancellationToken).ConfigureAwait(false);
        var evaluation = verification.Evaluation;
        var duplicateNames = ToolDefinitionHasher.FindDuplicateNames(definitions);
        var nextDefinitions = new Dictionary<string, ToolDefinition>(StringComparer.Ordinal);
        foreach (var definition in definitions)
        {
            if (!duplicateNames.Contains(definition.Name))
            {
                nextDefinitions[definition.Name] = definition;
            }
        }

        string guardStatus;
        lock (_pinGate)
        {
            guardStatus = _pinDirty || evaluation.HasUnapproved || evaluation.ServerIdentityChanged
                ? "pin_required"
                : "ok";
            _toolDefinitions = nextDefinitions;
            _lastPinEvaluation = evaluation;
            _pinRevision = verification.Revision;
            _pinDirty = false;
        }

        var decision = evaluation.HasUnapproved ? "pin_required" : "approved";
        WriteEvidence(
            "MCP_SCHEMA",
            string.Join(",", evaluation.UnapprovedTools),
            decision,
            guardStatus,
            0,
            evaluation.Reason,
            string.Empty,
            string.Empty);
    }

    private void HandleNotification(JsonElement root)
    {
        var method = JsonRpcMessage.GetMethod(root) ?? string.Empty;
        if (string.Equals(method, McpMethods.ToolsListChanged, StringComparison.Ordinal) ||
            HasToolsListChangedSignal(root))
        {
            InvalidatePin("toolsListChanged");
        }
    }

    private void InvalidatePin(string reason)
    {
        lock (_pinGate)
        {
            var invalidatedTools = _toolDefinitions.Keys
                .OrderBy(key => key, StringComparer.Ordinal)
                .ToArray();
            _pinDirty = true;
            _toolDefinitions.Clear();
            _accumulatedTools.Clear();
            _lastPinEvaluation = new PinEvaluation(
                false,
                invalidatedTools,
                Array.Empty<string>(),
                "tool list changed; re-list and approve before the next call");
        }

        WriteEvidence("MCP_SCHEMA", string.Empty, "pin_invalidated", "pin_required", 0, reason, string.Empty, string.Empty);
    }

    private (PinEvaluation Evaluation, string SchemaHash, int PinRevision) EvaluatePinSnapshot(string tool)
    {
        lock (_pinGate)
        {
            var evaluation = EvaluatePinUnlocked(tool);
            var schemaHash = _toolDefinitions.TryGetValue(tool, out var definition)
                ? definition.DefinitionSha256
                : string.Empty;
            return (evaluation, schemaHash, _pinRevision);
        }
    }

    private PinEvaluation EvaluatePinUnlocked(string tool)
    {
        if (_lastPinEvaluation is null)
        {
            return new PinEvaluation(false, [tool], [], "tools/list has not completed");
        }

        if (_lastPinEvaluation.ServerIdentityChanged)
        {
            return _lastPinEvaluation;
        }

        if (_pinDirty)
        {
            return new PinEvaluation(false, [tool], [], "the tool list changed and requires approval");
        }

        if (!_toolDefinitions.ContainsKey(tool))
        {
            return new PinEvaluation(false, [tool], [], "tool definition was not observed");
        }

        return _lastPinEvaluation.ApprovedTools.Contains(tool, StringComparer.Ordinal) &&
               !_lastPinEvaluation.UnapprovedTools.Contains(tool, StringComparer.Ordinal)
            ? new PinEvaluation(false, [], [tool], "approved")
            : new PinEvaluation(false, [tool], [], "tool definition is not approved");
    }

    private static bool HasCursor(JsonElement root) =>
        JsonRpcMessage.GetParams(root) is { } parameters &&
        parameters.ValueKind == JsonValueKind.Object &&
        parameters.TryGetProperty("cursor", out var cursor) &&
        cursor.ValueKind == JsonValueKind.String &&
        !string.IsNullOrWhiteSpace(cursor.GetString());

    private static bool HasToolsListChangedSignal(JsonElement element, int depth = 0)
    {
        if (depth > 8)
        {
            return false;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    if (string.Equals(property.Name, "toolsListChanged", StringComparison.Ordinal))
                    {
                        if (property.Value.ValueKind is JsonValueKind.True or JsonValueKind.Object or JsonValueKind.Array)
                        {
                            return true;
                        }
                    }

                    if (property.Name is "method" or "event" or "type" or "topic" or "notification" &&
                        property.Value.ValueKind == JsonValueKind.String)
                    {
                        var value = property.Value.GetString();
                        if (string.Equals(value, "toolsListChanged", StringComparison.Ordinal) ||
                            string.Equals(value, McpMethods.ToolsListChanged, StringComparison.Ordinal))
                        {
                            return true;
                        }
                    }

                    if (property.Name is "events" or "notifications" or "params" or "data" or "changes" or "result" &&
                        HasToolsListChangedSignal(property.Value, depth + 1))
                    {
                        return true;
                    }
                }

                return false;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var value = item.GetString();
                        if (string.Equals(value, "toolsListChanged", StringComparison.Ordinal) ||
                            string.Equals(value, McpMethods.ToolsListChanged, StringComparison.Ordinal))
                        {
                            return true;
                        }
                    }
                    else if (HasToolsListChangedSignal(item, depth + 1))
                    {
                        return true;
                    }
                }

                return false;
            default:
                return false;
        }
    }

    private ServerIdentity BuildIdentity() =>
        ServerIdentityFactory.Create(
            _options.ServerId,
            _options.ExecutablePath,
            _options.Arguments,
            _options.Cwd,
            Environment.GetEnvironmentVariables().Keys.Cast<string>(),
            _era.Era.ToString().ToLowerInvariant());

    private void WriteInspection(string eventType, string tool, InspectionResult inspection, int durationMs, string errorCode)
    {
        var decision = inspection.Action switch
        {
            FindingAction.Block => "block",
            FindingAction.Flag => "flag",
            _ => "allow",
        };
        var status = inspection.HasFlag ? "flagged" : "inspected";
        WriteEvidence(
            eventType,
            tool,
            decision,
            status,
            durationMs,
            inspection.Findings.FirstOrDefault()?.RuleId ?? errorCode,
            string.Empty,
            string.Empty);
    }

    private void WriteEvidence(
        string eventType,
        string tool,
        string decision,
        string guardStatus,
        int durationMs,
        string errorCode,
        string? call,
        string? schemaHash)
    {
        try
        {
            var degraded = _verdictProvider is AxiomIpcVerdictProvider axiom && !axiom.ServiceAvailable;
            _evidence.Write(EvidenceEvent.Create(
                eventType,
                tool,
                decision,
                degraded ? "degraded" : guardStatus,
                durationMs,
                errorCode,
                _options.SessionId,
                call ?? string.Empty,
                _options.ServerId,
                tool,
                schemaHash,
                _era.Era.ToString().ToLowerInvariant()));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Axiom MCP Guard: evidence write failed: {exception.Message}");
        }
    }

    private static string GetToolName(JsonElement root)
    {
        if (JsonRpcMessage.GetParams(root) is { } parameters &&
            parameters.ValueKind == JsonValueKind.Object &&
            parameters.TryGetProperty("name", out var name) &&
            name.ValueKind == JsonValueKind.String)
        {
            return name.GetString() ?? string.Empty;
        }

        return string.Empty;
    }

    private static JsonElement GetArguments(JsonElement root)
    {
        if (JsonRpcMessage.GetParams(root) is { } parameters &&
            parameters.ValueKind == JsonValueKind.Object &&
            parameters.TryGetProperty("arguments", out var arguments))
        {
            return arguments.Clone();
        }

        using var empty = JsonDocument.Parse("{}");
        return empty.RootElement.Clone();
    }

    private static async Task PumpStderrAsync(ChildProcessHost child, CancellationToken cancellationToken)
    {
        var secretDetector = new SecretDetector();
        using var reader = new StreamReader(child.StandardError, leaveOpen: true);
        while (!cancellationToken.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
            if (line is null)
            {
                return;
            }

            var redacted = secretDetector.Redact(line);
            await Console.Error.WriteLineAsync($"[mcp-server] {redacted}").ConfigureAwait(false);
        }
    }

    private static async Task IgnoreCancellationAsync(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown.
        }
    }

    private static int ElapsedMilliseconds(long started) =>
        (int)Math.Min(int.MaxValue, Stopwatch.GetElapsedTime(started).TotalMilliseconds);

    private sealed record PendingCall(string Method, string ToolName, long Started, bool HasCursor = false);
}
