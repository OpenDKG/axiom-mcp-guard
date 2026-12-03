// SPDX-License-Identifier: GPL-3.0-or-later
using Axiom.McpGuard.Core.Enforcement.AxiomIpc;

namespace Axiom.McpGuard.Core.Pinning;

public sealed record PinVerification(PinEvaluation Evaluation, int Revision, string Source);

public interface IPinVerifier
{
    Task<PinVerification> VerifyAsync(
        ServerIdentity identity,
        IReadOnlyList<ToolDefinition> tools,
        CancellationToken cancellationToken);
}

/// <summary>Phase 0 local pin store. Used directly in Lite mode and as the Axiom fallback.</summary>
public sealed class LocalPinVerifier(PinStore store, bool trustOnFirstUse) : IPinVerifier
{
    private readonly PinStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly bool _trustOnFirstUse = trustOnFirstUse;

    public Task<PinVerification> VerifyAsync(
        ServerIdentity identity,
        IReadOnlyList<ToolDefinition> tools,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var evaluation = _store.EvaluateAndUpdate(identity, tools, _trustOnFirstUse);
        return Task.FromResult(new PinVerification(evaluation, 0, "local"));
    }
}

/// <summary>
/// Asks Axiom's service-owned pin store through mcp.verify_pin. Falls back to the local store when
/// the service is absent or does not advertise the command, and reports that degradation.
/// </summary>
public sealed class AxiomPinVerifier(
    AxiomIpcClient? client = null,
    LocalPinVerifier? fallback = null) : IPinVerifier
{
    private readonly AxiomIpcClient _client = client ?? new AxiomIpcClient();
    private readonly LocalPinVerifier _fallback = fallback
        ?? new LocalPinVerifier(new PinStore(Path.Combine(Path.GetTempPath(), "axiom-mcpguard-fallback-pin.json")), trustOnFirstUse: false);

    public bool ServiceAvailable { get; private set; }

    public async Task<PinVerification> VerifyAsync(
        ServerIdentity identity,
        IReadOnlyList<ToolDefinition> tools,
        CancellationToken cancellationToken)
    {
        var request = new VerifyPinRequest
        {
            ServerId = identity.ServerId,
            ExecutablePath = identity.ExecutablePath,
            ExecutableSha256 = identity.ExecutableSha256,
            ArgsSha256 = identity.ArgsSha256,
            Cwd = identity.Cwd,
            EnvKeys = identity.EnvKeys,
            ProtocolEra = identity.ProtocolEra,
            Tools = tools.Select(tool => new VerifyPinTool
            {
                Name = tool.Name,
                DefinitionSha256 = tool.DefinitionSha256,
            }).ToArray(),

        };

        try
        {
            var response = await _client.VerifyPinAsync(request, cancellationToken).ConfigureAwait(false);
            ServiceAvailable = true;
            var duplicateNames = ToolDefinitionHasher.FindDuplicateNames(tools);
            var approved = response.Approved
                .Where(name => !duplicateNames.Contains(name))
                .Distinct(StringComparer.Ordinal)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();
            var blocked = response.Blocked
                .Concat(duplicateNames)
                .Concat(tools.Select(tool => tool.Name).Except(approved, StringComparer.Ordinal))
                .Distinct(StringComparer.Ordinal)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();
            var reason = duplicateNames.Count > 0 ? "duplicate tool definitions detected" : response.Reason;
            var evaluation = new PinEvaluation(false, blocked, approved, reason);
            return new PinVerification(evaluation, response.PinRevision, "axiom");
        }
        catch (IpcClientException exception) when (
            exception.Code is IpcErrorCodes.ServiceUnavailable or IpcErrorCodes.UnknownCommand or IpcErrorCodes.NotSupported)
        {
            ServiceAvailable = false;
            var local = await _fallback.VerifyAsync(identity, tools, cancellationToken).ConfigureAwait(false);
            return local with { Source = "local-fallback" };
        }
        catch (IpcClientException)
        {
            ServiceAvailable = false;
            var local = await _fallback.VerifyAsync(identity, tools, cancellationToken).ConfigureAwait(false);
            return local with { Source = "local-fallback" };
        }
    }
}
