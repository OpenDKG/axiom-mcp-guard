// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers;
using System.Text;

namespace Axiom.McpGuard.Core.JsonRpc;

/// <summary>
/// Newline-delimited JSON-RPC framing with a hard byte cap. One instance per stream preserves
/// leftover bytes between lines.
/// </summary>
public sealed class JsonRpcFramer(Stream input, Stream output)
{
    public const int DefaultMaxBytes = 16 * 1024 * 1024;

    private readonly Stream _input = input ?? throw new ArgumentNullException(nameof(input));
    private readonly Stream _output = output ?? throw new ArgumentNullException(nameof(output));
    private readonly byte[] _buffer = new byte[16 * 1024];
    private int _offset;
    private int _count;

    public async Task<string?> ReadLineAsync(int maxBytes = DefaultMaxBytes, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);

        var line = new ArrayBufferWriter<byte>(1024);
        while (true)
        {
            if (_offset == _count)
            {
                _count = await _input.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
                _offset = 0;
                if (_count == 0)
                {
                    return line.WrittenCount == 0 ? null : Decode(line.WrittenSpan);
                }
            }

            var span = _buffer.AsSpan(_offset, _count - _offset);
            var newline = span.IndexOf((byte)'\n');
            if (newline >= 0)
            {
                Append(line, span[..newline], maxBytes);
                _offset += newline + 1;
                return Decode(line.WrittenSpan);
            }

            Append(line, span, maxBytes);
            _offset = _count;
        }
    }

    public async Task WriteLineAsync(string line, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(line);
        var bytes = Encoding.UTF8.GetBytes(line + "\n");
        await _output.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await _output.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static void Append(ArrayBufferWriter<byte> line, ReadOnlySpan<byte> bytes, int maxBytes)
    {
        if (line.WrittenCount + bytes.Length > maxBytes)
        {
            throw new JsonRpcFrameTooLargeException(maxBytes);
        }

        line.Write(bytes);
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

public sealed class JsonRpcFrameTooLargeException(int maxBytes)
    : Exception($"JSON-RPC frame exceeded the {maxBytes} byte limit.");
