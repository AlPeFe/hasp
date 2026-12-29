using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Hasp.Core;

/// <summary>
/// Thread-safe encrypted vault storage (<c>vault.enc</c>) supporting either a 0600 master keyfile
/// (<c>master.key</c>) or in-memory passphrase derivation (PBKDF2-SHA512 600,000 iterations).
/// All writes are atomic (temp file 0600 -> fsync -> atomic move).
/// </summary>
public sealed class VaultStore : IDisposable
{
    public const string DefaultVaultFileName = "vault.enc";
    public const string DefaultKeyFileName = "master.key";

    private static ReadOnlySpan<byte> VaultMagic => "HSPV"u8;
    private const byte VaultFormatVersion = 1;
    private const byte ModeKeyFile = 1;
    private const byte ModePassphrase = 2;

    private readonly Lock _sync = new();
    private readonly byte[] _masterKey;
    private readonly byte[] _payloadKey;
    private readonly byte[]? _passphraseSalt;
    private readonly int _passphraseIterations;
    private readonly Dictionary<string, SecretEntry> _secrets;
    private bool _disposed;

    public string VaultDirectory { get; }
    public string VaultFilePath { get; }
    public string KeyFilePath { get; }
    public bool IsPassphraseMode { get; }

    private VaultStore(
        string vaultDirectory,
        string vaultFilePath,
        string keyFilePath,
        bool isPassphraseMode,
        byte[] masterKey,
        byte[]? passphraseSalt,
        int passphraseIterations,
        Dictionary<string, SecretEntry> secrets)
    {
        VaultDirectory = vaultDirectory;
        VaultFilePath = vaultFilePath;
        KeyFilePath = keyFilePath;
        IsPassphraseMode = isPassphraseMode;
        _masterKey = masterKey;
        _payloadKey = VaultCrypto.DeriveSubkey(masterKey, VaultCrypto.PurposeVaultPayload);
        _passphraseSalt = passphraseSalt;
        _passphraseIterations = passphraseIterations;
        _secrets = secrets;
    }

    public static VaultStore InitializeWithKeyFile(string directory, bool overwrite = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);

        var fullDir = Path.GetFullPath(directory);
        var vaultPath = Path.Combine(fullDir, DefaultVaultFileName);
        var keyPath = Path.Combine(fullDir, DefaultKeyFileName);

        if (!overwrite && (File.Exists(vaultPath) || File.Exists(keyPath)))
        {
            throw new InvalidOperationException($"Vault already exists in '{fullDir}'.");
        }

        HaspFileIo.EnsurePrivateDirectory(fullDir);

        var masterKey = VaultCrypto.GenerateMasterKey();
        var keyHex = Convert.ToHexStringLower(masterKey);
        HaspFileIo.WriteAllTextAtomic(keyPath, keyHex + "\n", ownerOnly: true);

        var store = new VaultStore(
            fullDir,
            vaultPath,
            keyPath,
            isPassphraseMode: false,
            masterKey,
            passphraseSalt: null,
            passphraseIterations: 0,
            secrets: new Dictionary<string, SecretEntry>(StringComparer.Ordinal));

        store.SaveLocked();
        return store;
    }

    public static VaultStore InitializeWithPassphrase(string directory, string passphrase, bool overwrite = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (string.IsNullOrWhiteSpace(passphrase))
        {
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
        }

        var fullDir = Path.GetFullPath(directory);
        var vaultPath = Path.Combine(fullDir, DefaultVaultFileName);
        var keyPath = Path.Combine(fullDir, DefaultKeyFileName);

        if (!overwrite && File.Exists(vaultPath))
        {
            throw new InvalidOperationException($"Vault already exists in '{fullDir}'.");
        }

        HaspFileIo.EnsurePrivateDirectory(fullDir);

        var salt = VaultCrypto.GenerateRandomBytes(VaultCrypto.SaltSizeBytes);
        var masterKey = VaultCrypto.DeriveKeyFromPassphrase(passphrase, salt, VaultCrypto.Pbkdf2Iterations);

        var store = new VaultStore(
            fullDir,
            vaultPath,
            keyPath,
            isPassphraseMode: true,
            masterKey,
            passphraseSalt: salt,
            passphraseIterations: VaultCrypto.Pbkdf2Iterations,
            secrets: new Dictionary<string, SecretEntry>(StringComparer.Ordinal));

        store.SaveLocked();
        return store;
    }

    public static VaultStore OpenWithKeyFile(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        var fullDir = Path.GetFullPath(directory);
        return OpenWithKeyFile(
            Path.Combine(fullDir, DefaultVaultFileName),
            Path.Combine(fullDir, DefaultKeyFileName));
    }

    public static VaultStore OpenWithKeyFile(string vaultFilePath, string keyFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vaultFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyFilePath);

        var fullVault = Path.GetFullPath(vaultFilePath);
        var fullKey = Path.GetFullPath(keyFilePath);
        var fullDir = Path.GetDirectoryName(fullVault)
            ?? throw new InvalidOperationException($"Cannot determine directory for '{vaultFilePath}'.");

        if (!File.Exists(fullVault))
        {
            throw new FileNotFoundException("Vault file not found.", fullVault);
        }

        if (!File.Exists(fullKey))
        {
            throw new FileNotFoundException("Master key file not found.", fullKey);
        }

        var masterKey = ReadMasterKeyFile(fullKey);
        try
        {
            var raw = File.ReadAllBytes(fullVault);
            var (mode, header, envelope, _, _) = ParseVaultFile(raw);
            if (mode != ModeKeyFile)
            {
                throw new InvalidOperationException("Vault is passphrase-protected and cannot be opened with a keyfile.");
            }

            var payloadKey = VaultCrypto.DeriveSubkey(masterKey, VaultCrypto.PurposeVaultPayload);
            try
            {
                var secrets = DecryptVaultPayload(payloadKey, header, envelope);
                return new VaultStore(
                    fullDir,
                    fullVault,
                    fullKey,
                    isPassphraseMode: false,
                    masterKey,
                    passphraseSalt: null,
                    passphraseIterations: 0,
                    secrets: secrets);
            }
            finally
            {
                VaultCrypto.ZeroMemory(payloadKey);
            }
        }
        catch
        {
            VaultCrypto.ZeroMemory(masterKey);
            throw;
        }
    }

    public static VaultStore OpenWithPassphrase(string directory, string passphrase)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (string.IsNullOrWhiteSpace(passphrase))
        {
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
        }

        var fullDir = Path.GetFullPath(directory);
        var fullVault = Path.Combine(fullDir, DefaultVaultFileName);
        var fullKey = Path.Combine(fullDir, DefaultKeyFileName);

        if (!File.Exists(fullVault))
        {
            throw new FileNotFoundException("Vault file not found.", fullVault);
        }

        var raw = File.ReadAllBytes(fullVault);
        var (mode, header, envelope, salt, iterations) = ParseVaultFile(raw);
        if (mode != ModePassphrase || salt is null)
        {
            throw new InvalidOperationException("Vault is keyfile-protected and cannot be opened with a passphrase.");
        }

        var masterKey = VaultCrypto.DeriveKeyFromPassphrase(passphrase, salt, iterations);
        try
        {
            var payloadKey = VaultCrypto.DeriveSubkey(masterKey, VaultCrypto.PurposeVaultPayload);
            try
            {
                var secrets = DecryptVaultPayload(payloadKey, header, envelope);
                return new VaultStore(
                    fullDir,
                    fullVault,
                    fullKey,
                    isPassphraseMode: true,
                    masterKey,
                    passphraseSalt: salt,
                    passphraseIterations: iterations,
                    secrets: secrets);
            }
            finally
            {
                VaultCrypto.ZeroMemory(payloadKey);
            }
        }
        catch
        {
            VaultCrypto.ZeroMemory(masterKey);
            throw;
        }
    }

    public static bool IsPassphraseProtected(string directory)
    {
        var vaultPath = Path.Combine(Path.GetFullPath(directory), DefaultVaultFileName);
        if (!File.Exists(vaultPath))
        {
            return false;
        }

        Span<byte> prefix = stackalloc byte[6];
        using var fs = File.OpenRead(vaultPath);
        if (fs.Read(prefix) < 6)
        {
            return false;
        }

        return prefix[..4].SequenceEqual(VaultMagic) && prefix[5] == ModePassphrase;
    }

    public int Count
    {
        get
        {
            lock (_sync)
            {
                ThrowIfDisposed();
                return _secrets.Count;
            }
        }
    }

    public byte[] DeriveSubkey(string purpose, ReadOnlySpan<byte> salt = default)
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            return VaultCrypto.DeriveSubkey(_masterKey, purpose, salt);
        }
    }

    public SecretMetadata SetSecret(
        string name,
        string value,
        string description = "",
        IEnumerable<string>? scopes = null,
        IEnumerable<string>? allowedHosts = null,
        bool allowRawRead = false,
        string? envVarName = null,
        IEnumerable<string>? tags = null)
    {
        var validName = NameValidation.ValidateSecretName(name);
        ArgumentNullException.ThrowIfNull(value);
        var validEnvVar = NameValidation.ValidateEnvVarName(envVarName);
        var normScopes = NameValidation.NormalizeScopes(scopes, defaultToShared: true);
        var normHosts = NameValidation.NormalizeAllowedHosts(allowedHosts);
        var normTags = NameValidation.NormalizeTags(tags);

        lock (_sync)
        {
            ThrowIfDisposed();
            var now = DateTimeOffset.UtcNow;

            SecretEntry entry;
            if (_secrets.TryGetValue(validName, out var existing))
            {
                var valueChanged = !VaultCrypto.FixedTimeEqualsUtf8(existing.Value, value);
                entry = existing with
                {
                    Value = value,
                    Description = description ?? "",
                    Scopes = normScopes,
                    AllowedHosts = normHosts,
                    AllowRawRead = allowRawRead,
                    EnvVarName = validEnvVar,
                    Tags = normTags,
                    UpdatedAt = now,
                    RotationCount = valueChanged ? existing.RotationCount + 1 : existing.RotationCount
                };
            }
            else
            {
                entry = new SecretEntry(
                    Name: validName,
                    Value: value,
                    Description: description ?? "",
                    Scopes: normScopes,
                    AllowedHosts: normHosts,
                    AllowRawRead: allowRawRead,
                    EnvVarName: validEnvVar,
                    Tags: normTags,
                    CreatedAt: now,
                    UpdatedAt: now,
                    RotationCount: 0);
            }

            _secrets[validName] = entry;
            SaveLocked();
            return entry.ToMetadata();
        }
    }

    public SecretMetadata RotateSecret(string name, string newValue)
    {
        var validName = NameValidation.ValidateSecretName(name);
        ArgumentNullException.ThrowIfNull(newValue);

        lock (_sync)
        {
            ThrowIfDisposed();
            if (!_secrets.TryGetValue(validName, out var existing))
            {
                throw new KeyNotFoundException($"Secret '{validName}' not found.");
            }

            var updated = existing with
            {
                Value = newValue,
                UpdatedAt = DateTimeOffset.UtcNow,
                RotationCount = existing.RotationCount + 1
            };

            _secrets[validName] = updated;
            SaveLocked();
            return updated.ToMetadata();
        }
    }

    public bool RemoveSecret(string name)
    {
        var validName = NameValidation.ValidateSecretName(name);

        lock (_sync)
        {
            ThrowIfDisposed();
            if (!_secrets.Remove(validName))
            {
                return false;
            }

            SaveLocked();
            return true;
        }
    }

    public SecretMetadata? GetMetadata(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            return _secrets.TryGetValue(name, out var entry) ? entry.ToMetadata() : null;
        }
    }

    public SecretEntry? GetSecret(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            return _secrets.TryGetValue(name, out var entry) ? entry : null;
        }
    }

    public IReadOnlyList<SecretMetadata> ListMetadata(string? scopeFilter = null)
    {
        var normalizedFilter = string.IsNullOrWhiteSpace(scopeFilter)
            ? null
            : NameValidation.ValidateScopeName(scopeFilter);

        lock (_sync)
        {
            ThrowIfDisposed();
            IEnumerable<SecretEntry> query = _secrets.Values;
            if (normalizedFilter is not null)
            {
                query = query.Where(e => e.Scopes.Contains(normalizedFilter, StringComparer.OrdinalIgnoreCase));
            }

            return query
                .OrderBy(static e => e.Name, StringComparer.Ordinal)
                .Select(static e => e.ToMetadata())
                .ToArray();
        }
    }

    public IReadOnlyList<SecretMetadata> ListMetadataForScopes(IEnumerable<string> allowedScopes)
    {
        var scopeSet = new HashSet<string>(
            (allowedScopes ?? []).Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

        if (scopeSet.Count == 0)
        {
            return [];
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            return _secrets.Values
                .Where(e => e.Scopes.Any(s => scopeSet.Contains(s)))
                .OrderBy(static e => e.Name, StringComparer.Ordinal)
                .Select(static e => e.ToMetadata())
                .ToArray();
        }
    }

    public IReadOnlyList<SecretEntry> GetAllSecrets(string? scopeFilter = null)
    {
        var normalizedFilter = string.IsNullOrWhiteSpace(scopeFilter)
            ? null
            : NameValidation.ValidateScopeName(scopeFilter);

        lock (_sync)
        {
            ThrowIfDisposed();
            IEnumerable<SecretEntry> query = _secrets.Values;
            if (normalizedFilter is not null)
            {
                query = query.Where(e => e.Scopes.Contains(normalizedFilter, StringComparer.OrdinalIgnoreCase));
            }

            return query
                .OrderBy(static e => e.Name, StringComparer.Ordinal)
                .ToArray();
        }
    }

    public IReadOnlyList<string> GetAllSecretValues()
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            return _secrets.Values
                .Select(static e => e.Value)
                .Where(static v => !string.IsNullOrEmpty(v))
                .ToArray();
        }
    }

    public void Reload()
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            var raw = File.ReadAllBytes(VaultFilePath);
            var (_, header, envelope, _, _) = ParseVaultFile(raw);
            var loaded = DecryptVaultPayload(_payloadKey, header, envelope);

            _secrets.Clear();
            foreach (var (key, value) in loaded)
            {
                _secrets[key] = value;
            }
        }
    }

    internal SecretMetadata ImportEntry(SecretEntry entry, bool overwriteExisting, out bool imported, out bool overwritten)
    {
        var validName = NameValidation.ValidateSecretName(entry.Name);

        lock (_sync)
        {
            ThrowIfDisposed();
            var exists = _secrets.ContainsKey(validName);
            if (exists && !overwriteExisting)
            {
                imported = false;
                overwritten = false;
                return _secrets[validName].ToMetadata();
            }

            var normalized = entry with
            {
                Name = validName,
                Description = entry.Description ?? "",
                Scopes = NameValidation.NormalizeScopes(entry.Scopes, defaultToShared: true),
                AllowedHosts = NameValidation.NormalizeAllowedHosts(entry.AllowedHosts),
                EnvVarName = NameValidation.ValidateEnvVarName(entry.EnvVarName),
                Tags = NameValidation.NormalizeTags(entry.Tags)
            };

            _secrets[validName] = normalized;
            SaveLocked();
            imported = true;
            overwritten = exists;
            return normalized.ToMetadata();
        }
    }

    private void SaveLocked()
    {
        var doc = new VaultPayloadDocument(
            Version: 1,
            UpdatedAt: DateTimeOffset.UtcNow,
            Secrets: _secrets.Values.OrderBy(static s => s.Name, StringComparer.Ordinal).ToArray());

        var plaintext = JsonSerializer.SerializeToUtf8Bytes(doc, HaspJson.Compact);
        try
        {
            var header = BuildVaultHeader(IsPassphraseMode, _passphraseSalt, _passphraseIterations);
            var envelope = VaultCrypto.Encrypt(_payloadKey, plaintext, VaultCrypto.PurposeVaultPayload, extraAad: header);

            var output = new byte[header.Length + envelope.Length];
            header.CopyTo(output, 0);
            envelope.CopyTo(output, header.Length);

            HaspFileIo.WriteAllBytesAtomic(VaultFilePath, output, ownerOnly: true);
        }
        finally
        {
            VaultCrypto.ZeroMemory(plaintext);
        }
    }

    private static byte[] BuildVaultHeader(bool isPassphraseMode, byte[]? salt, int iterations)
    {
        if (!isPassphraseMode)
        {
            var header = new byte[6];
            VaultMagic.CopyTo(header.AsSpan(0, 4));
            header[4] = VaultFormatVersion;
            header[5] = ModeKeyFile;
            return header;
        }

        if (salt is null || salt.Length != VaultCrypto.SaltSizeBytes)
        {
            throw new InvalidOperationException("Passphrase vault requires a 32-byte salt.");
        }

        var passHeader = new byte[6 + VaultCrypto.SaltSizeBytes + 4];
        VaultMagic.CopyTo(passHeader.AsSpan(0, 4));
        passHeader[4] = VaultFormatVersion;
        passHeader[5] = ModePassphrase;
        salt.CopyTo(passHeader, 6);
        BinaryPrimitives.WriteInt32BigEndian(passHeader.AsSpan(6 + VaultCrypto.SaltSizeBytes, 4), iterations);
        return passHeader;
    }

    private static (byte Mode, byte[] Header, byte[] Envelope, byte[]? Salt, int Iterations) ParseVaultFile(byte[] raw)
    {
        if (raw.Length < 6)
        {
            throw new CryptographicException("Vault file is truncated.");
        }

        if (!raw.AsSpan(0, 4).SequenceEqual(VaultMagic))
        {
            throw new CryptographicException("Invalid vault file magic header.");
        }

        var version = raw[4];
        if (version != VaultFormatVersion)
        {
            throw new CryptographicException($"Unsupported vault file version: {version}.");
        }

        var mode = raw[5];
        if (mode == ModeKeyFile)
        {
            var header = raw[..6];
            var envelope = raw[6..];
            return (mode, header, envelope, null, 0);
        }

        if (mode == ModePassphrase)
        {
            const int headerLen = 6 + VaultCrypto.SaltSizeBytes + 4;
            if (raw.Length < headerLen)
            {
                throw new CryptographicException("Passphrase vault header is truncated.");
            }

            var header = raw[..headerLen];
            var salt = raw[6..(6 + VaultCrypto.SaltSizeBytes)];
            var iterations = BinaryPrimitives.ReadInt32BigEndian(raw.AsSpan(6 + VaultCrypto.SaltSizeBytes, 4));
            if (iterations < VaultCrypto.MinPbkdf2Iterations)
            {
                throw new CryptographicException($"Invalid PBKDF2 iteration count in vault header: {iterations}.");
            }

            var envelope = raw[headerLen..];
            return (mode, header, envelope, salt, iterations);
        }

        throw new CryptographicException($"Unknown vault encryption mode: {mode}.");
    }

    private static Dictionary<string, SecretEntry> DecryptVaultPayload(
        ReadOnlySpan<byte> payloadKey,
        ReadOnlySpan<byte> header,
        ReadOnlySpan<byte> envelope)
    {
        var plaintext = VaultCrypto.Decrypt(payloadKey, envelope, VaultCrypto.PurposeVaultPayload, extraAad: header);
        try
        {
            var doc = JsonSerializer.Deserialize<VaultPayloadDocument>(plaintext, HaspJson.Compact)
                ?? throw new CryptographicException("Vault payload deserialized to null.");

            var dict = new Dictionary<string, SecretEntry>(StringComparer.Ordinal);
            foreach (var entry in doc.Secrets ?? [])
            {
                dict[entry.Name] = entry;
            }

            return dict;
        }
        finally
        {
            VaultCrypto.ZeroMemory(plaintext);
        }
    }

    private static byte[] ReadMasterKeyFile(string keyFilePath)
    {
        var rawBytes = File.ReadAllBytes(keyFilePath);
        try
        {
            if (rawBytes.Length == VaultCrypto.KeySizeBytes)
            {
                return [.. rawBytes];
            }

            var text = Encoding.UTF8.GetString(rawBytes).Trim();
            if (text.Length == VaultCrypto.KeySizeBytes * 2)
            {
                return Convert.FromHexString(text);
            }

            throw new CryptographicException("Master key file must contain 32 raw bytes or a 64-character hex key.");
        }
        finally
        {
            VaultCrypto.ZeroMemory(rawBytes);
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            VaultCrypto.ZeroMemory(_masterKey);
            VaultCrypto.ZeroMemory(_payloadKey);
            _secrets.Clear();
        }
    }

    private sealed record VaultPayloadDocument(
        int Version,
        DateTimeOffset UpdatedAt,
        SecretEntry[] Secrets);
}
