// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Axiom.McpGuard.Core.JsonRpc;

namespace Axiom.McpGuard.Core.Audit;

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(EvidenceChainEntry))]
internal sealed partial class EvidenceChainJsonContext : JsonSerializerContext;

public sealed record EvidenceChainEntry
{
    public required string TimestampUtc { get; init; }

    public required string EventSha256 { get; init; }

    public required string PrevHash { get; init; }

    public required string EntryHash { get; init; }
}

public sealed record ChainVerificationResult(bool Valid, int Entries, string? Error);

/// <summary>
/// Local key storage for the evidence HMAC chain. On Windows the 32-byte key is protected with
/// CurrentUser DPAPI inside a versioned <c>DPAPI1</c> envelope; on Unix it is created atomically
/// with mode 0600.
/// </summary>
public static class EvidenceKeyStore
{
    public const int KeyBytes = 32;

    private static ReadOnlySpan<byte> DpapiPrefix => "DPAPI1"u8;

    public static byte[] LoadOrCreate(string path)
    {
        var full = Path.GetFullPath(path);
        if (File.Exists(full))
        {
            return LoadExisting(full);
        }

        var directory = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var key = RandomNumberGenerator.GetBytes(KeyBytes);
        var payload = PreparePayloadForDisk(key);
        var temporary = CreateUniqueTempPath(full);

        try
        {
            WriteKeyFile(temporary, payload);
            File.Move(temporary, full, overwrite: false);
            return key;
        }
        catch (IOException) when (File.Exists(full))
        {
            TryDeleteFile(temporary);
            return LoadExisting(full);
        }
        catch
        {
            TryDeleteFile(temporary);
            throw;
        }
    }

    internal static byte[] ResolveKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length > KeyBytes && key.AsSpan().StartsWith(DpapiPrefix))
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new InvalidDataException("DPAPI-protected evidence key cannot be opened on this OS.");
            }

            var unprotected = WindowsDpapi.Unprotect(key.AsSpan(DpapiPrefix.Length));
            if (unprotected.Length != KeyBytes)
            {
                throw new InvalidDataException(
                    $"Unprotected evidence key must be {KeyBytes} bytes, got {unprotected.Length}.");
            }

            return unprotected;
        }

        return key;
    }

    private static byte[] LoadExisting(string full)
    {
        var existing = File.ReadAllBytes(full);
        if (existing.AsSpan().StartsWith(DpapiPrefix))
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new InvalidDataException($"DPAPI-protected evidence key cannot be opened on this OS: {full}");
            }

            var blob = existing.AsSpan(DpapiPrefix.Length);
            var unprotected = WindowsDpapi.Unprotect(blob);
            if (unprotected.Length != KeyBytes)
            {
                throw new InvalidDataException(
                    $"Unprotected evidence key must be {KeyBytes} bytes, got {unprotected.Length}: {full}");
            }

            return unprotected;
        }

        if (existing.Length == KeyBytes)
        {
            if (OperatingSystem.IsWindows())
            {
                MigrateLegacyKeyToDpapi(full, existing);
            }

            return existing;
        }

        throw new InvalidDataException(
            $"Evidence key must be {KeyBytes} bytes or a valid DPAPI1 envelope: {full}");
    }

    private static void MigrateLegacyKeyToDpapi(string full, byte[] legacyKey)
    {
        var payload = PreparePayloadForDisk(legacyKey);
        var temporary = CreateUniqueTempPath(full);
        try
        {
            WriteKeyFile(temporary, payload);
            File.Move(temporary, full, overwrite: true);
        }
        catch
        {
            TryDeleteFile(temporary);
            throw;
        }
    }

    private static byte[] PreparePayloadForDisk(byte[] key)
    {
        if (!OperatingSystem.IsWindows())
        {
            return key;
        }

        var protectedBlob = WindowsDpapi.Protect(key);
        var envelope = new byte[DpapiPrefix.Length + protectedBlob.Length];
        DpapiPrefix.CopyTo(envelope);
        protectedBlob.CopyTo(envelope.AsSpan(DpapiPrefix.Length));
        return envelope;
    }

    private static void WriteKeyFile(string path, byte[] payload)
    {
        if (!OperatingSystem.IsWindows())
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            };
            using var stream = new FileStream(path, options);
            stream.Write(payload);
            return;
        }

        File.WriteAllBytes(path, payload);
    }

    private static string CreateUniqueTempPath(string full) =>
        $"{full}.tmp.{Environment.ProcessId}.{Guid.NewGuid():N}";

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup of temporary file.
        }
    }

    private static class WindowsDpapi
    {
        private const int CryptProtectUiForbidden = 0x01;

        [StructLayout(LayoutKind.Sequential)]
        private struct DataBlob
        {
            public int CbData;
            public IntPtr PbData;
        }

        public static byte[] Protect(byte[] plaintext)
        {
            var inBlob = default(DataBlob);
            var outBlob = default(DataBlob);
            try
            {
                inBlob.CbData = plaintext.Length;
                inBlob.PbData = Marshal.AllocHGlobal(plaintext.Length);
                Marshal.Copy(plaintext, 0, inBlob.PbData, plaintext.Length);

                if (!CryptProtectData(
                        ref inBlob,
                        null,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        CryptProtectUiForbidden,
                        out outBlob))
                {
                    var error = Marshal.GetLastWin32Error();
                    throw new CryptographicException(
                        $"DPAPI CryptProtectData failed with Win32 error {error}.",
                        new Win32Exception(error));
                }

                var result = new byte[outBlob.CbData];
                Marshal.Copy(outBlob.PbData, result, 0, outBlob.CbData);
                return result;
            }
            finally
            {
                if (inBlob.PbData != IntPtr.Zero)
                {
                    ZeroUnmanagedMemory(inBlob.PbData, inBlob.CbData);
                    Marshal.FreeHGlobal(inBlob.PbData);
                }

                if (outBlob.PbData != IntPtr.Zero)
                {
                    _ = LocalFree(outBlob.PbData);
                }
            }
        }

        public static byte[] Unprotect(ReadOnlySpan<byte> protectedBlob)
        {
            if (protectedBlob.IsEmpty)
            {
                throw new InvalidDataException("DPAPI evidence key payload is empty.");
            }

            var inBlob = default(DataBlob);
            var outBlob = default(DataBlob);
            try
            {
                var managedIn = protectedBlob.ToArray();
                inBlob.CbData = managedIn.Length;
                inBlob.PbData = Marshal.AllocHGlobal(managedIn.Length);
                Marshal.Copy(managedIn, 0, inBlob.PbData, managedIn.Length);

                if (!CryptUnprotectData(
                        ref inBlob,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        CryptProtectUiForbidden,
                        out outBlob))
                {
                    var error = Marshal.GetLastWin32Error();
                    throw new InvalidDataException(
                        $"DPAPI CryptUnprotectData failed with Win32 error {error}.",
                        new Win32Exception(error));
                }

                var result = new byte[outBlob.CbData];
                Marshal.Copy(outBlob.PbData, result, 0, outBlob.CbData);
                return result;
            }
            finally
            {
                if (inBlob.PbData != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(inBlob.PbData);
                }

                if (outBlob.PbData != IntPtr.Zero)
                {
                    ZeroUnmanagedMemory(outBlob.PbData, outBlob.CbData);
                    _ = LocalFree(outBlob.PbData);
                }
            }
        }

        private static void ZeroUnmanagedMemory(IntPtr pointer, int length)
        {
            if (pointer == IntPtr.Zero || length <= 0)
            {
                return;
            }

            var zeros = new byte[length];
            Marshal.Copy(zeros, 0, pointer, length);
        }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptProtectData(
            ref DataBlob pDataIn,
            string? szDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            int dwFlags,
            out DataBlob pDataOut);

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUnprotectData(
            ref DataBlob pDataIn,
            IntPtr ppszDataDescr,
            IntPtr pOptionalEntropy,
            IntPtr pvReserved,
            IntPtr pPromptStruct,
            int dwFlags,
            out DataBlob pDataOut);

        [DllImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern IntPtr LocalFree(IntPtr hMem);
    }
}

public static class EvidenceChain
{
    public const string Genesis = "genesis";

    public static string Compute(byte[] key, string previousHash, string eventSha256)
    {
        ArgumentNullException.ThrowIfNull(key);
        using var hmac = new HMACSHA256(key);
        var bytes = Encoding.UTF8.GetBytes(previousHash + "\n" + eventSha256);
        return Convert.ToHexStringLower(hmac.ComputeHash(bytes));
    }

    public static string HashEvent(string eventJson) => Hashing.Sha256Hex(eventJson);

    public static string LoadLastHash(string chainPath)
    {
        if (!File.Exists(chainPath))
        {
            return Genesis;
        }

        var last = File.ReadLines(chainPath).LastOrDefault(line => !string.IsNullOrWhiteSpace(line));
        if (last is null)
        {
            return Genesis;
        }

        try
        {
            using var document = JsonDocument.Parse(last);
            if (document.RootElement.ValueKind != JsonValueKind.Object ||
                !document.RootElement.TryGetProperty("entryHash", out var entryHash) ||
                entryHash.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException($"Last chain entry is missing a valid 'entryHash': {chainPath}");
            }

            var value = entryHash.GetString();
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new InvalidDataException($"Last chain entry has an empty 'entryHash': {chainPath}");
            }

            return value;
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException($"Last chain entry is malformed JSON: {chainPath}", exception);
        }
    }

    public static ChainVerificationResult Verify(string evidencePath, string chainPath, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        byte[] resolvedKey;
        try
        {
            resolvedKey = EvidenceKeyStore.ResolveKey(key);
        }
        catch (InvalidDataException exception)
        {
            return new ChainVerificationResult(false, 0, exception.Message);
        }

        if (!File.Exists(evidencePath))
        {
            return new ChainVerificationResult(false, 0, $"evidence file not found: {evidencePath}");
        }

        if (!File.Exists(chainPath))
        {
            return new ChainVerificationResult(false, 0, $"chain file not found: {chainPath}");
        }

        var evidence = File.ReadAllLines(evidencePath);
        var chain = File.ReadAllLines(chainPath);
        if (evidence.Length != chain.Length)
        {
            return new ChainVerificationResult(
                false,
                0,
                $"line count mismatch: evidence={evidence.Length}, chain={chain.Length}");
        }

        var previous = Genesis;
        for (var index = 0; index < chain.Length; index++)
        {
            var eventHash = HashEvent(evidence[index]);
            EvidenceChainEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize(chain[index], EvidenceChainJsonContext.Default.EvidenceChainEntry);
            }
            catch (JsonException)
            {
                return new ChainVerificationResult(false, index, $"chain line {index + 1} is malformed");
            }

            if (entry is null)
            {
                return new ChainVerificationResult(false, index, $"chain line {index + 1} is empty");
            }

            if (!string.Equals(entry.EventSha256, eventHash, StringComparison.Ordinal))
            {
                return new ChainVerificationResult(false, index, $"evidence hash mismatch at line {index + 1}");
            }

            if (!string.Equals(entry.PrevHash, previous, StringComparison.Ordinal))
            {
                return new ChainVerificationResult(false, index, $"chain link mismatch at line {index + 1}");
            }

            var expected = Compute(resolvedKey, previous, eventHash);
            var actualBytes = Encoding.UTF8.GetBytes(entry.EntryHash);
            var expectedBytes = Encoding.UTF8.GetBytes(expected);
            if (!CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
            {
                return new ChainVerificationResult(false, index, $"HMAC mismatch at line {index + 1}");
            }

            previous = entry.EntryHash;
        }

        return new ChainVerificationResult(true, chain.Length, null);
    }
}
