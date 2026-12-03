// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Axiom.McpGuard.Core.Enforcement.AxiomIpc;

public static class IpcProtocol
{
    public const int CurrentVersion = 1;
    public const int MaxMessageBytes = 256 * 1024;
    public const int MaxResponseBytes = 4 * 1024 * 1024;
}

public sealed record IpcEnvelope
{
    public int Version { get; init; } = IpcProtocol.CurrentVersion;

    public Guid Id { get; init; } = Guid.NewGuid();

    public required string Type { get; init; }

    public DateTimeOffset RequestedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    public JsonElement? Payload { get; init; }
}

public sealed record IpcError(string Code, string Message);

public sealed record IpcResponse
{
    public required Guid Id { get; init; }

    public required bool Ok { get; init; }

    public JsonElement? Result { get; init; }

    public IpcError? Error { get; init; }

    public long? CurrentRevision { get; init; }
}

public static class IpcErrorCodes
{
    public const string UnknownCommand = "unknown_command";
    public const string NotSupported = "not_supported";
    public const string MessageTooLarge = "message_too_large";
    public const string InvalidRequest = "invalid_request";
    public const string Unauthorized = "unauthorized";
    public const string InternalError = "internal_error";
    public const string ServiceUnavailable = "service_unavailable";
}

public static class IpcPipe
{
    public const string Name = "Axiom.Service.v1";
    public const string UnixSocketPath = "/var/run/axiom/axiom.sock";
    public const string UnixSocketVariable = "AXIOM_IPC_SOCKET";

    public static string Endpoint =>
        OperatingSystem.IsWindows()
            ? Name
            : string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(UnixSocketVariable))
                ? UnixSocketPath
                : Environment.GetEnvironmentVariable(UnixSocketVariable)!.Trim();

    public static string Resolve(string pipeName) =>
        string.Equals(pipeName, Name, StringComparison.Ordinal) ? Endpoint : pipeName;
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(IpcEnvelope))]
[JsonSerializable(typeof(IpcResponse))]
[JsonSerializable(typeof(EnforcementEvaluateRequest))]
[JsonSerializable(typeof(EnforcementVerdictDto))]
[JsonSerializable(typeof(VerifyPinRequest))]
[JsonSerializable(typeof(VerifyPinResponse))]
[JsonSerializable(typeof(CapabilitiesResponse))]
internal sealed partial class AxiomIpcJsonContext : JsonSerializerContext;

public sealed class IpcClientException(string code, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public string Code { get; } = code;

    public bool ServiceResponded { get; init; }
}

public sealed class IpcLineReader(Stream stream)
{
    private const byte Terminator = (byte)'\n';
    private readonly byte[] _buffer = new byte[16 * 1024];
    private int _offset;
    private int _count;

    public async Task<string?> ReadLineAsync(int maxBytes, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        var output = new ArrayBufferWriter<byte>(1024);
        while (true)
        {
            if (_offset == _count)
            {
                _count = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
                _offset = 0;
                if (_count == 0)
                {
                    return output.WrittenCount == 0 ? null : Decode(output.WrittenSpan);
                }
            }

            var span = _buffer.AsSpan(_offset, _count - _offset);
            var newline = span.IndexOf(Terminator);
            if (newline >= 0)
            {
                Append(output, span[..newline], maxBytes);
                _offset += newline + 1;
                return Decode(output.WrittenSpan);
            }

            Append(output, span, maxBytes);
            _offset = _count;
        }
    }

    private static void Append(ArrayBufferWriter<byte> output, ReadOnlySpan<byte> bytes, int maxBytes)
    {
        if (output.WrittenCount + bytes.Length > maxBytes)
        {
            throw new IpcClientException(IpcErrorCodes.MessageTooLarge, $"IPC message exceeded the {maxBytes} byte limit.");
        }

        output.Write(bytes);
    }

    private static string Decode(ReadOnlySpan<byte> bytes)
    {
        var length = bytes.Length;
        if (length > 0 && bytes[length - 1] == (byte)'\r')
        {
            length--;
        }

        return Encoding.UTF8.GetString(bytes[..length]);
    }
}

public static class IpcLineWriter
{
    public static Task WriteLineAsync(Stream stream, string line, CancellationToken cancellationToken) =>
        WriteLineAsync(stream, line, IpcProtocol.MaxMessageBytes, cancellationToken);

    public static async Task WriteLineAsync(Stream stream, string line, int maxBytes, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        var byteCount = Encoding.UTF8.GetByteCount(line) + 1;
        if (byteCount > maxBytes)
        {
            throw new IpcClientException(IpcErrorCodes.MessageTooLarge, $"IPC message exceeded the {maxBytes} byte limit.");
        }

        var bytes = Encoding.UTF8.GetBytes(line + "\n");
        await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
