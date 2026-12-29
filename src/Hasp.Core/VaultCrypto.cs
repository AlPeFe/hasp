using System.Security.Cryptography;
using System.Text;

namespace Hasp.Core;

/// <summary>
/// Pure .NET BCL authenticated encryption, key derivation, and constant-time primitives for Hasp.
/// </summary>
public static class VaultCrypto
{
    public const byte CurrentFormatVersion = 1;
    public const int KeySizeBytes = 32;      // AES-256
    public const int NonceSizeBytes = 12;    // Standard 96-bit GCM nonce
    public const int TagSizeBytes = 16;      // Full 128-bit GCM authentication tag
    public const int SaltSizeBytes = 32;     // 256-bit KDF salt
    public const int Pbkdf2Iterations = 600_000;
    public const int MinPbkdf2Iterations = 100_000;

    public const string PurposeVaultPayload = "vault-payload";
    public const string PurposeAuditHmac = "audit-hmac";
    public const string PurposeExportBundle = "export-bundle";
    public const string PurposeAdminSession = "admin-session";

    private static ReadOnlySpan<byte> EnvelopeMagic => "HASP"u8;
    private const int EnvelopeHeaderSize = 4 + 1 + NonceSizeBytes + TagSizeBytes; // 33 bytes

    private const string PrefixAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789";

    public static byte[] GenerateRandomBytes(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        var buffer = new byte[length];
        RandomNumberGenerator.Fill(buffer);
        return buffer;
    }

    public static byte[] GenerateMasterKey() => GenerateRandomBytes(KeySizeBytes);

    /// <summary>
    /// Generates an agent bearer token formatted as hsp_&lt;prefix&gt;_&lt;random&gt;.
    /// </summary>
    public static (string Token, string TokenPrefix, string TokenHashSha256) GenerateAgentToken()
    {
        Span<byte> prefixBytes = stackalloc byte[8];
        RandomNumberGenerator.Fill(prefixBytes);

        Span<char> prefixChars = stackalloc char[8];
        for (var i = 0; i < prefixChars.Length; i++)
        {
            prefixChars[i] = PrefixAlphabet[prefixBytes[i] % PrefixAlphabet.Length];
        }

        var shortPrefix = new string(prefixChars);
        var randomBytes = GenerateRandomBytes(24); // 192 bits of entropy -> 32 base64url chars
        try
        {
            var randomPart = ToBase64Url(randomBytes);
            var tokenPrefix = $"hsp_{shortPrefix}";
            var fullToken = $"{tokenPrefix}_{randomPart}";
            var hashHex = ComputeSha256Hex(fullToken);
            return (fullToken, tokenPrefix, hashHex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(randomBytes);
        }
    }

    /// <summary>
    /// Derives a 256-bit master key from a passphrase using PBKDF2-HMAC-SHA512.
    /// </summary>
    public static byte[] DeriveKeyFromPassphrase(
        string passphrase,
        ReadOnlySpan<byte> salt,
        int iterations = Pbkdf2Iterations)
    {
        if (string.IsNullOrEmpty(passphrase))
        {
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
        }

        if (salt.Length < 16)
        {
            throw new ArgumentException("Salt must be at least 16 bytes.", nameof(salt));
        }

        if (iterations < MinPbkdf2Iterations)
        {
            throw new ArgumentOutOfRangeException(
                nameof(iterations),
                iterations,
                $"PBKDF2 iterations must be at least {MinPbkdf2Iterations}.");
        }

        var passBytes = Encoding.UTF8.GetBytes(passphrase);
        try
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                passBytes,
                salt,
                iterations,
                HashAlgorithmName.SHA512,
                KeySizeBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passBytes);
        }
    }

    /// <summary>
    /// Derives a domain-separated 256-bit subkey from a master key using HKDF-SHA256.
    /// </summary>
    public static byte[] DeriveSubkey(
        ReadOnlySpan<byte> masterKey,
        string purpose,
        ReadOnlySpan<byte> salt = default)
    {
        if (masterKey.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Master key must be {KeySizeBytes} bytes.", nameof(masterKey));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("HKDF purpose must not be empty.", nameof(purpose));
        }

        var info = Encoding.UTF8.GetBytes($"hasp-hkdf-v{CurrentFormatVersion}:{purpose}");
        var output = new byte[KeySizeBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, output, salt, info);
        return output;
    }

    /// <summary>
    /// Encrypts plaintext with AES-256-GCM using a 12-byte random nonce, 16-byte tag,
    /// and AAD binding format version + purpose (+ optional extra context).
    /// Envelope format: [HASP (4B)][Version (1B)][Nonce (12B)][Tag (16B)][Ciphertext (N B)].
    /// </summary>
    public static byte[] Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> plaintext,
        string purpose,
        ReadOnlySpan<byte> extraAad = default)
    {
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Encryption key must be {KeySizeBytes} bytes.", nameof(key));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Encryption purpose must not be empty.", nameof(purpose));
        }

        var envelope = new byte[EnvelopeHeaderSize + plaintext.Length];
        EnvelopeMagic.CopyTo(envelope.AsSpan(0, 4));
        envelope[4] = CurrentFormatVersion;

        var nonce = envelope.AsSpan(5, NonceSizeBytes);
        RandomNumberGenerator.Fill(nonce);

        var tag = envelope.AsSpan(5 + NonceSizeBytes, TagSizeBytes);
        var ciphertext = envelope.AsSpan(EnvelopeHeaderSize, plaintext.Length);
        var aad = BuildAad(CurrentFormatVersion, purpose, extraAad);

        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        return envelope;
    }

    /// <summary>
    /// Decrypts and authenticates an AES-256-GCM envelope produced by <see cref="Encrypt"/>.
    /// Throws <see cref="CryptographicException"/> on any modification to header, nonce, tag, ciphertext, or AAD.
    /// </summary>
    public static byte[] Decrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> envelope,
        string purpose,
        ReadOnlySpan<byte> extraAad = default)
    {
        if (key.Length != KeySizeBytes)
        {
            throw new ArgumentException($"Decryption key must be {KeySizeBytes} bytes.", nameof(key));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Decryption purpose must not be empty.", nameof(purpose));
        }

        if (envelope.Length < EnvelopeHeaderSize)
        {
            throw new CryptographicException("Encrypted envelope is truncated.");
        }

        if (!envelope.Slice(0, 4).SequenceEqual(EnvelopeMagic))
        {
            throw new CryptographicException("Invalid encrypted envelope magic header.");
        }

        var version = envelope[4];
        if (version != CurrentFormatVersion)
        {
            throw new CryptographicException($"Unsupported encrypted envelope version: {version}.");
        }

        var nonce = envelope.Slice(5, NonceSizeBytes);
        var tag = envelope.Slice(5 + NonceSizeBytes, TagSizeBytes);
        var ciphertext = envelope.Slice(EnvelopeHeaderSize);
        var aad = BuildAad(version, purpose, extraAad);

        var plaintext = new byte[ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    public static byte[] BuildAad(byte formatVersion, string purpose, ReadOnlySpan<byte> extraAad = default)
    {
        var prefix = Encoding.UTF8.GetBytes($"HASP|v{formatVersion}|{purpose}|");
        if (extraAad.IsEmpty)
        {
            return prefix;
        }

        var combined = new byte[prefix.Length + extraAad.Length];
        prefix.CopyTo(combined, 0);
        extraAad.CopyTo(combined.AsSpan(prefix.Length));
        return combined;
    }

    public static bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(left, right);
    }

    public static bool FixedTimeEqualsUtf8(string? left, string? right)
    {
        if (left is null || right is null)
        {
            return false;
        }

        var leftBytes = Encoding.UTF8.GetBytes(left);
        var rightBytes = Encoding.UTF8.GetBytes(right);
        try
        {
            return FixedTimeEquals(leftBytes, rightBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(leftBytes);
            CryptographicOperations.ZeroMemory(rightBytes);
        }
    }

    public static void ZeroMemory(Span<byte> buffer) => CryptographicOperations.ZeroMemory(buffer);

    public static byte[] ComputeSha256(ReadOnlySpan<byte> data) => SHA256.HashData(data);

    public static string ComputeSha256Hex(ReadOnlySpan<byte> data) =>
        Convert.ToHexStringLower(SHA256.HashData(data));

    public static string ComputeSha256Hex(string utf8Text)
    {
        var bytes = Encoding.UTF8.GetBytes(utf8Text);
        try
        {
            return Convert.ToHexStringLower(SHA256.HashData(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static string ComputeHmacSha256Hex(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, data));

    public static string ToBase64Url(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data)
            .Replace('+', '-')
            .Replace('/', '_')
            .TrimEnd('=');
}
