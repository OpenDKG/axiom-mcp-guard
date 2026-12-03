// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Pipes;
using System.Text.Json;

namespace Axiom.McpGuard.Core.Enforcement.AxiomIpc;

/// <summary>
/// Minimal same-user named-pipe client for Axiom's enforcement.evaluate command. It connects per
/// request so a restarted service is picked up without stale state.
/// </summary>
public sealed class AxiomIpcClient(
    string pipeName = IpcPipe.Name,
    TimeSpan? connectTimeout = null,
    TimeSpan? requestTimeout = null)
{
    private static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(5);

    public async Task<EnforcementVerdictDto> EvaluateAsync(
        EnforcementEvaluateRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(requestTimeout ?? DefaultRequestTimeout);
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                IpcPipe.Resolve(pipeName),
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            await pipe.ConnectAsync(
                (int)(connectTimeout ?? DefaultConnectTimeout).TotalMilliseconds,
                timeout.Token).ConfigureAwait(false);

            var payload = JsonSerializer.SerializeToElement(
                request,
                AxiomIpcJsonContext.Default.EnforcementEvaluateRequest);
            var envelope = new IpcEnvelope
            {
                Type = "enforcement.evaluate",
                Payload = payload,
            };

            var line = JsonSerializer.Serialize(envelope, AxiomIpcJsonContext.Default.IpcEnvelope);
            await IpcLineWriter.WriteLineAsync(pipe, line, timeout.Token).ConfigureAwait(false);

            var responseLine = await new IpcLineReader(pipe)
                .ReadLineAsync(IpcProtocol.MaxResponseBytes, timeout.Token)
                .ConfigureAwait(false)
                ?? throw new IpcClientException(
                    IpcErrorCodes.ServiceUnavailable,
                    "The Axiom service closed the pipe without a response.");

            var response = JsonSerializer.Deserialize(responseLine, AxiomIpcJsonContext.Default.IpcResponse)
                ?? throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned an empty response.");

            if (response.Id != envelope.Id)
            {
                throw new IpcClientException(
                    IpcErrorCodes.InvalidRequest,
                    "The Axiom service returned a response with a mismatched request ID.");
            }

            if (!response.Ok)
            {
                throw new IpcClientException(
                    response.Error?.Code ?? IpcErrorCodes.InternalError,
                    response.Error?.Message ?? "The Axiom service rejected the request.")
                {
                    ServiceResponded = true,
                };
            }

            if (response.Result is not { } result)
            {
                throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned no result.");
            }

            return result.Deserialize(AxiomIpcJsonContext.Default.EnforcementVerdictDto)
                ?? throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The enforcement verdict could not be read.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, "The Axiom service did not respond in time.");
        }
        catch (TimeoutException exception)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, "The Axiom service pipe was not available in time.", exception);
        }
        catch (IOException exception)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, exception.Message, exception);
        }
        catch (UnauthorizedAccessException exception)
        {
            throw new IpcClientException(IpcErrorCodes.Unauthorized, "Access to the Axiom service pipe was denied.", exception);
        }
        catch (JsonException exception)
        {
            throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned malformed JSON.", exception);
        }
    }

    public async Task<VerifyPinResponse> VerifyPinAsync(
        VerifyPinRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(requestTimeout ?? DefaultRequestTimeout);
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                IpcPipe.Resolve(pipeName),
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            await pipe.ConnectAsync(
                (int)(connectTimeout ?? DefaultConnectTimeout).TotalMilliseconds,
                timeout.Token).ConfigureAwait(false);

            var payload = JsonSerializer.SerializeToElement(
                request,
                AxiomIpcJsonContext.Default.VerifyPinRequest);
            var envelope = new IpcEnvelope
            {
                Type = "mcp.verify_pin",
                Payload = payload,
            };

            var line = JsonSerializer.Serialize(envelope, AxiomIpcJsonContext.Default.IpcEnvelope);
            await IpcLineWriter.WriteLineAsync(pipe, line, timeout.Token).ConfigureAwait(false);

            var responseLine = await new IpcLineReader(pipe)
                .ReadLineAsync(IpcProtocol.MaxResponseBytes, timeout.Token)
                .ConfigureAwait(false)
                ?? throw new IpcClientException(
                    IpcErrorCodes.ServiceUnavailable,
                    "The Axiom service closed the pipe without a response.");

            var response = JsonSerializer.Deserialize(responseLine, AxiomIpcJsonContext.Default.IpcResponse)
                ?? throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned an empty response.");

            if (response.Id != envelope.Id)
            {
                throw new IpcClientException(
                    IpcErrorCodes.InvalidRequest,
                    "The Axiom service returned a response with a mismatched request ID.");
            }

            if (!response.Ok)
            {
                throw new IpcClientException(
                    response.Error?.Code ?? IpcErrorCodes.InternalError,
                    response.Error?.Message ?? "The Axiom service rejected the request.")
                {
                    ServiceResponded = true,
                };
            }

            if (response.Result is not { } result)
            {
                throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned no result.");
            }

            return result.Deserialize(AxiomIpcJsonContext.Default.VerifyPinResponse)
                ?? throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The verify-pin response could not be read.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, "The Axiom service did not respond in time.");
        }
        catch (TimeoutException exception)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, "The Axiom service pipe was not available in time.", exception);
        }
        catch (IOException exception)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, exception.Message, exception);
        }
        catch (UnauthorizedAccessException exception)
        {
            throw new IpcClientException(IpcErrorCodes.Unauthorized, "Access to the Axiom service pipe was denied.", exception);
        }
        catch (JsonException exception)
        {
            throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned malformed JSON.", exception);
        }
    }

    public async Task<CapabilitiesResponse> CapabilitiesAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(requestTimeout ?? DefaultRequestTimeout);
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                IpcPipe.Resolve(pipeName),
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            await pipe.ConnectAsync(
                (int)(connectTimeout ?? DefaultConnectTimeout).TotalMilliseconds,
                timeout.Token).ConfigureAwait(false);

            var envelope = new IpcEnvelope
            {
                Type = "capabilities",
                Payload = null,
            };

            var line = JsonSerializer.Serialize(envelope, AxiomIpcJsonContext.Default.IpcEnvelope);
            await IpcLineWriter.WriteLineAsync(pipe, line, timeout.Token).ConfigureAwait(false);

            var responseLine = await new IpcLineReader(pipe)
                .ReadLineAsync(IpcProtocol.MaxResponseBytes, timeout.Token)
                .ConfigureAwait(false)
                ?? throw new IpcClientException(
                    IpcErrorCodes.ServiceUnavailable,
                    "The Axiom service closed the pipe without a response.");

            var response = JsonSerializer.Deserialize(responseLine, AxiomIpcJsonContext.Default.IpcResponse)
                ?? throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned an empty response.");

            if (response.Id != envelope.Id)
            {
                throw new IpcClientException(
                    IpcErrorCodes.InvalidRequest,
                    "The Axiom service returned a response with a mismatched request ID.");
            }

            if (!response.Ok)
            {
                throw new IpcClientException(
                    response.Error?.Code ?? IpcErrorCodes.InternalError,
                    response.Error?.Message ?? "The Axiom service rejected the request.")
                {
                    ServiceResponded = true,
                };
            }

            if (response.Result is not { } result)
            {
                throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned no result.");
            }

            return result.Deserialize(AxiomIpcJsonContext.Default.CapabilitiesResponse)
                ?? throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The capabilities response could not be read.");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, "The Axiom service did not respond in time.");
        }
        catch (TimeoutException exception)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, "The Axiom service pipe was not available in time.", exception);
        }
        catch (IOException exception)
        {
            throw new IpcClientException(IpcErrorCodes.ServiceUnavailable, exception.Message, exception);
        }
        catch (UnauthorizedAccessException exception)
        {
            throw new IpcClientException(IpcErrorCodes.Unauthorized, "Access to the Axiom service pipe was denied.", exception);
        }
        catch (JsonException exception)
        {
            throw new IpcClientException(IpcErrorCodes.InvalidRequest, "The Axiom service returned malformed JSON.", exception);
        }
    }
}
