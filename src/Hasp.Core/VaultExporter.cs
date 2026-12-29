using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Hasp.Core;

/// <summary>
/// Portable encrypted vault backup (<c>.hasp.enc</c>, PBKDF2-SHA512 600k + HKDF-SHA256 + AES-256-GCM)
/// plus explicit opt-in metadata/JSON and <c>.env</c> exports for human CLI/UI operators.
/// </summary>
public static class VaultExporter
{
    public const string EncryptedFormatId = "hasp-export-v1";
    public const string EncryptedKdfName = "PBKDF2-SHA512";
    public const string EncryptedCipherName = "AES-256-GCM";

    /// <summary>
    /// Exports vault secrets (optionally filtered by scope) into a portable passphrase-encrypted
    /// <c>.hasp.enc</c> JSON bundle authenticated with AES-256-GCM.
    /// </summary>
    public static byte[] ExportEncrypted(
        VaultStore vault,
        string passphrase,
        string? scopeFilter = null)
    {
        ArgumentNullException.ThrowIfNull(vault);
        if (string.IsNullOrWhiteSpace(passphrase))
        {
            throw new ArgumentException("Export passphrase must not be empty.", nameof(passphrase));
        }

        var secrets = vault.GetAllSecrets(scopeFilter).ToArray();
        var secretsJsonBytes = JsonSerializer.SerializeToUtf8Bytes(secrets, HaspJson.Compact);
        string checksum;
        try
        {
            checksum = VaultCrypto.ComputeSha256Hex(secretsJsonBytes);
        }
        finally
        {
            VaultCrypto.ZeroMemory(secretsJsonBytes);
        }

        var manifest = new VaultExportManifest(
            FormatVersion: 1,
            ExportedAt: DateTimeOffset.UtcNow,
            ScopeFilter: string.IsNullOrWhiteSpace(scopeFilter) ? null : NameValidation.ValidateScopeName(scopeFilter),
            SecretCount: secrets.Length,
            SecretNames: secrets.Select(static s => s.Name).ToArray(),
            ChecksumSha256: checksum);

        var payload = new EncryptedExportPayload(manifest, secrets);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(payload, HaspJson.Compact);

        var salt = VaultCrypto.GenerateRandomBytes(VaultCrypto.SaltSizeBytes);
        var saltB64 = Convert.ToBase64String(salt);
        var aadText = BuildExportAad(EncryptedFormatId, EncryptedKdfName, VaultCrypto.Pbkdf2Iterations, EncryptedCipherName, saltB64);
        var aadBytes = Encoding.UTF8.GetBytes(aadText);

        var derivedMaster = VaultCrypto.DeriveKeyFromPassphrase(passphrase, salt, VaultCrypto.Pbkdf2Iterations);
        var exportKey = VaultCrypto.DeriveSubkey(derivedMaster, VaultCrypto.PurposeExportBundle, salt);

        try
        {
            var nonce = VaultCrypto.GenerateRandomBytes(VaultCrypto.NonceSizeBytes);
            var tag = new byte[VaultCrypto.TagSizeBytes];
            var ciphertext = new byte[plaintext.Length];

            using (var aes = new AesGcm(exportKey, VaultCrypto.TagSizeBytes))
            {
                aes.Encrypt(nonce, plaintext, ciphertext, tag, aadBytes);
            }

            var bundle = new EncryptedExportBundle(
                Format: EncryptedFormatId,
                Kdf: EncryptedKdfName,
                Iterations: VaultCrypto.Pbkdf2Iterations,
                Cipher: EncryptedCipherName,
                SaltBase64: saltB64,
                NonceBase64: Convert.ToBase64String(nonce),
                TagBase64: Convert.ToBase64String(tag),
                CiphertextBase64: Convert.ToBase64String(ciphertext));

            return JsonSerializer.SerializeToUtf8Bytes(bundle, HaspJson.Indented);
        }
        finally
        {
            VaultCrypto.ZeroMemory(plaintext);
            VaultCrypto.ZeroMemory(derivedMaster);
            VaultCrypto.ZeroMemory(exportKey);
        }
    }

    public static void ExportEncryptedToFile(
        VaultStore vault,
        string outputPath,
        string passphrase,
        string? scopeFilter = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        var bundleBytes = ExportEncrypted(vault, passphrase, scopeFilter);
        HaspFileIo.WriteAllBytesAtomic(outputPath, bundleBytes, ownerOnly: true);
    }

    /// <summary>
    /// Decrypts and verifies a <c>.hasp.enc</c> bundle and imports its secrets into <paramref name="vault"/>.
    /// Throws <see cref="CryptographicException"/> if the passphrase is wrong or the bundle was tampered.
    /// </summary>
    public static VaultImportResult ImportEncrypted(
        VaultStore vault,
        ReadOnlySpan<byte> bundleBytes,
        string passphrase,
        bool overwriteExisting = false)
    {
        ArgumentNullException.ThrowIfNull(vault);
        if (string.IsNullOrWhiteSpace(passphrase))
        {
            throw new ArgumentException("Import passphrase must not be empty.", nameof(passphrase));
        }

        EncryptedExportBundle bundle;
        try
        {
            bundle = JsonSerializer.Deserialize<EncryptedExportBundle>(bundleBytes, HaspJson.Indented)
                ?? throw new CryptographicException("Export bundle deserialized to null.");
        }
        catch (JsonException ex)
        {
            throw new CryptographicException("Invalid encrypted export bundle JSON.", ex);
        }

        if (!string.Equals(bundle.Format, EncryptedFormatId, StringComparison.Ordinal))
        {
            throw new CryptographicException($"Unsupported export bundle format: '{bundle.Format}'.");
        }

        if (!string.Equals(bundle.Kdf, EncryptedKdfName, StringComparison.Ordinal))
        {
            throw new CryptographicException($"Unsupported export KDF: '{bundle.Kdf}'.");
        }

        if (!string.Equals(bundle.Cipher, EncryptedCipherName, StringComparison.Ordinal))
        {
            throw new CryptographicException($"Unsupported export cipher: '{bundle.Cipher}'.");
        }

        if (bundle.Iterations < VaultCrypto.MinPbkdf2Iterations || bundle.Iterations > 5_000_000)
        {
            throw new CryptographicException($"Export PBKDF2 iteration count is out of allowed range: {bundle.Iterations}.");
        }

        byte[] salt, nonce, tag, ciphertext;
        try
        {
            salt = Convert.FromBase64String(bundle.SaltBase64);
            nonce = Convert.FromBase64String(bundle.NonceBase64);
            tag = Convert.FromBase64String(bundle.TagBase64);
            ciphertext = Convert.FromBase64String(bundle.CiphertextBase64);
        }
        catch (FormatException ex)
        {
            throw new CryptographicException("Corrupted base64 field in export bundle.", ex);
        }

        if (salt.Length < 16 || nonce.Length != VaultCrypto.NonceSizeBytes || tag.Length != VaultCrypto.TagSizeBytes)
        {
            throw new CryptographicException("Invalid cryptographic parameter size in export bundle.");
        }

        var aadText = BuildExportAad(bundle.Format, bundle.Kdf, bundle.Iterations, bundle.Cipher, bundle.SaltBase64);
        var aadBytes = Encoding.UTF8.GetBytes(aadText);

        var derivedMaster = VaultCrypto.DeriveKeyFromPassphrase(passphrase, salt, bundle.Iterations);
        var exportKey = VaultCrypto.DeriveSubkey(derivedMaster, VaultCrypto.PurposeExportBundle, salt);
        var plaintext = new byte[ciphertext.Length];

        try
        {
            using (var aes = new AesGcm(exportKey, VaultCrypto.TagSizeBytes))
            {
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aadBytes);
            }

            var payload = JsonSerializer.Deserialize<EncryptedExportPayload>(plaintext, HaspJson.Compact)
                ?? throw new CryptographicException("Decrypted export payload is null.");

            if (payload.Manifest is null || payload.Secrets is null)
            {
                throw new CryptographicException("Decrypted export payload is missing manifest or secrets.");
            }

            var secretsJsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload.Secrets, HaspJson.Compact);
            string computedChecksum;
            try
            {
                computedChecksum = VaultCrypto.ComputeSha256Hex(secretsJsonBytes);
            }
            finally
            {
                VaultCrypto.ZeroMemory(secretsJsonBytes);
            }

            if (!VaultCrypto.FixedTimeEqualsUtf8(computedChecksum, payload.Manifest.ChecksumSha256))
            {
                throw new CryptographicException("Export manifest checksum mismatch.");
            }

            var importedNames = new List<string>();
            var skippedNames = new List<string>();
            var overwrittenCount = 0;

            foreach (var entry in payload.Secrets)
            {
                vault.ImportEntry(entry, overwriteExisting, out var imported, out var overwritten);
                if (imported)
                {
                    importedNames.Add(entry.Name);
                    if (overwritten)
                    {
                        overwrittenCount++;
                    }
                }
                else
                {
                    skippedNames.Add(entry.Name);
                }
            }

            return new VaultImportResult(
                ImportedCount: importedNames.Count,
                SkippedCount: skippedNames.Count,
                OverwrittenCount: overwrittenCount,
                ImportedNames: importedNames.ToArray(),
                SkippedNames: skippedNames.ToArray());
        }
        finally
        {
            VaultCrypto.ZeroMemory(plaintext);
            VaultCrypto.ZeroMemory(derivedMaster);
            VaultCrypto.ZeroMemory(exportKey);
        }
    }

    public static VaultImportResult ImportEncryptedFromFile(
        VaultStore vault,
        string inputPath,
        string passphrase,
        bool overwriteExisting = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(inputPath);
        var bytes = File.ReadAllBytes(inputPath);
        return ImportEncrypted(vault, bytes, passphrase, overwriteExisting);
    }

    /// <summary>
    /// Exports vault inventory as JSON. Defaults to metadata-only (<paramref name="includeValues"/> = false)
    /// so secret values are never accidentally exported without explicit operator opt-in.
    /// </summary>
    public static string ExportJson(
        VaultStore vault,
        bool includeValues = false,
        string? scopeFilter = null)
    {
        ArgumentNullException.ThrowIfNull(vault);
        var normalizedScope = string.IsNullOrWhiteSpace(scopeFilter)
            ? null
            : NameValidation.ValidateScopeName(scopeFilter);

        if (!includeValues)
        {
            var metadata = vault.ListMetadata(normalizedScope);
            var safeDoc = new MetadataJsonExport(
                Format: "hasp-metadata-json-v1",
                ExportedAt: DateTimeOffset.UtcNow,
                IncludeValues: false,
                ScopeFilter: normalizedScope,
                Secrets: metadata.ToArray());

            return JsonSerializer.Serialize(safeDoc, HaspJson.Indented);
        }

        var entries = vault.GetAllSecrets(normalizedScope);
        var fullDoc = new PlaintextJsonExport(
            Format: "hasp-plaintext-json-v1",
            ExportedAt: DateTimeOffset.UtcNow,
            IncludeValues: true,
            ScopeFilter: normalizedScope,
            Secrets: entries.ToArray());

        return JsonSerializer.Serialize(fullDoc, HaspJson.Indented);
    }

    /// <summary>
    /// Exports vault secrets as a <c>.env</c> file. Strictly refuses unless <paramref name="includeValues"/>
    /// is explicitly set to <c>true</c>.
    /// </summary>
    public static string ExportDotEnv(
        VaultStore vault,
        bool includeValues = false,
        string? scopeFilter = null)
    {
        ArgumentNullException.ThrowIfNull(vault);

        if (!includeValues)
        {
            throw new InvalidOperationException(
                "Refusing plaintext .env export without explicit includeValues=true (--include-values). Use encrypted .hasp.enc or metadata JSON export instead.");
        }

        var entries = vault.GetAllSecrets(scopeFilter);
        var sb = new StringBuilder();
        sb.AppendLine("# Exported by Hasp (plaintext opt-in; handle with care)");

        foreach (var entry in entries)
        {
            var varName = !string.IsNullOrWhiteSpace(entry.EnvVarName)
                ? entry.EnvVarName
                : ToEnvVarName(entry.Name);

            sb.Append(varName)
              .Append("=\"")
              .Append(EscapeDotEnvValue(entry.Value))
              .AppendLine("\"");
        }

        return sb.ToString();
    }

    public static string ToEnvVarName(string secretName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secretName);
        var sb = new StringBuilder(secretName.Length);
        foreach (var ch in secretName)
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                sb.Append(char.ToUpperInvariant(ch));
            }
            else
            {
                sb.Append('_');
            }
        }

        if (sb.Length > 0 && char.IsAsciiDigit(sb[0]))
        {
            sb.Insert(0, '_');
        }

        return sb.ToString();
    }

    private static string EscapeDotEnvValue(string value) => value
        .Replace("\\", "\\\\", StringComparison.Ordinal)
        .Replace("\"", "\\\"", StringComparison.Ordinal)
        .Replace("$", "\\$", StringComparison.Ordinal)
        .Replace("\r", "\\r", StringComparison.Ordinal)
        .Replace("\n", "\\n", StringComparison.Ordinal);

    private static string BuildExportAad(
        string format,
        string kdf,
        int iterations,
        string cipher,
        string saltBase64) =>
        $"{format}|{kdf}|{iterations}|{cipher}|{saltBase64}";

    private sealed record EncryptedExportBundle(
        string Format,
        string Kdf,
        int Iterations,
        string Cipher,
        string SaltBase64,
        string NonceBase64,
        string TagBase64,
        string CiphertextBase64);

    private sealed record EncryptedExportPayload(
        VaultExportManifest Manifest,
        SecretEntry[] Secrets);

    private sealed record MetadataJsonExport(
        string Format,
        DateTimeOffset ExportedAt,
        bool IncludeValues,
        string? ScopeFilter,
        SecretMetadata[] Secrets);

    private sealed record PlaintextJsonExport(
        string Format,
        DateTimeOffset ExportedAt,
        bool IncludeValues,
        string? ScopeFilter,
        SecretEntry[] Secrets);
}
