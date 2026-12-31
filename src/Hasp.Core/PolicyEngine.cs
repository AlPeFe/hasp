using System.Security.Cryptography;
using System.Text.Json;

namespace Hasp.Core;

/// <summary>
/// Atomic persistence layer for <c>policy.json</c> with POSIX 0600 permissions.
/// </summary>
public sealed class PolicyStore
{
    public const string DefaultPolicyFileName = "policy.json";

    public string PolicyFilePath { get; }

    public PolicyStore(string policyFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(policyFilePath);
        PolicyFilePath = Path.GetFullPath(policyFilePath);
    }

    public PolicyDocument LoadOrInitialize()
    {
        if (!File.Exists(PolicyFilePath))
        {
            var doc = PolicyDocument.CreateDefault();
            Save(doc);
            return doc;
        }

        return Load();
    }

    public PolicyDocument Load()
    {
        if (!File.Exists(PolicyFilePath))
        {
            throw new FileNotFoundException("Policy file not found.", PolicyFilePath);
        }

        var json = File.ReadAllText(PolicyFilePath);
        return JsonSerializer.Deserialize<PolicyDocument>(json, HaspJson.Indented)
            ?? throw new InvalidDataException("Policy file deserialized to null.");
    }

    public void Save(PolicyDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        var json = JsonSerializer.Serialize(document, HaspJson.Indented);
        HaspFileIo.WriteAllTextAtomic(PolicyFilePath, json + "\n", ownerOnly: true);
    }
}

/// <summary>
/// Thread-safe agent profile registry, constant-time bearer token verification,
/// scope intersection enforcement, and per-profile sliding-window rate limiting.
/// </summary>
public sealed class PolicyEngine
{
    private readonly Lock _sync = new();
    private readonly PolicyStore _store;
    private readonly Dictionary<string, Queue<DateTimeOffset>> _rateWindows = new(StringComparer.OrdinalIgnoreCase);
    private PolicyDocument _document;

    public string PolicyFilePath => _store.PolicyFilePath;

    public PolicyEngine(PolicyStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _document = _store.LoadOrInitialize();
    }

    public static PolicyEngine LoadOrCreate(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        var fullDir = Path.GetFullPath(directory);
        HaspFileIo.EnsurePrivateDirectory(fullDir);
        var store = new PolicyStore(Path.Combine(fullDir, PolicyStore.DefaultPolicyFileName));
        return new PolicyEngine(store);
    }

    public PolicyDocument GetDocument()
    {
        lock (_sync)
        {
            return _document;
        }
    }

    public void Reload()
    {
        lock (_sync)
        {
            _document = _store.LoadOrInitialize();
        }
    }

    public (AgentProfile Profile, string RawToken) CreateProfile(
        string name,
        IEnumerable<string> scopes,
        bool allowHttp = true,
        bool allowExec = false,
        bool allowRawRead = false,
        int maxRequestsPerMinute = 60,
        IEnumerable<string>? allowedExecCommands = null,
        bool allowLocalExec = false)
    {
        var validName = NameValidation.ValidateProfileName(name);
        var normScopes = NameValidation.NormalizeScopes(scopes, defaultToShared: false);
        if (normScopes.Length == 0)
        {
            throw new ArgumentException("At least one scope must be assigned to an agent profile.", nameof(scopes));
        }

        if (maxRequestsPerMinute < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxRequestsPerMinute), "Rate limit must be non-negative.");
        }

        var normExecCommands = NameValidation.NormalizeAllowedExecCommands(allowedExecCommands);
        var (rawToken, tokenPrefix, tokenHash) = VaultCrypto.GenerateAgentToken();

        lock (_sync)
        {
            if (_document.Profiles.Any(p => string.Equals(p.Name, validName, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException($"Agent profile '{validName}' already exists.");
            }

            var profile = new AgentProfile(
                Name: validName,
                Scopes: normScopes,
                AllowRawRead: allowRawRead,
                AllowExec: allowExec,
                AllowHttp: allowHttp,
                MaxRequestsPerMinute: maxRequestsPerMinute,
                TokenHashSha256: tokenHash,
                TokenPrefix: tokenPrefix,
                CreatedAt: DateTimeOffset.UtcNow,
                Revoked: false,
                AllowedExecCommands: normExecCommands,
                AllowLocalExec: allowLocalExec);

            var updatedProfiles = _document.Profiles
                .Append(profile)
                .OrderBy(static p => p.Name, StringComparer.Ordinal)
                .ToArray();

            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                Profiles = updatedProfiles
            };

            _store.Save(_document);
            return (profile, rawToken);
        }
    }

    public (AgentProfile Profile, string RawToken) RotateProfileToken(string name)
    {
        var validName = NameValidation.ValidateProfileName(name);
        var (rawToken, tokenPrefix, tokenHash) = VaultCrypto.GenerateAgentToken();

        lock (_sync)
        {
            var index = Array.FindIndex(
                _document.Profiles,
                p => string.Equals(p.Name, validName, StringComparison.OrdinalIgnoreCase));

            if (index < 0)
            {
                throw new KeyNotFoundException($"Agent profile '{validName}' not found.");
            }

            var updated = _document.Profiles[index] with
            {
                TokenHashSha256 = tokenHash,
                TokenPrefix = tokenPrefix,
                Revoked = false
            };

            var profiles = (AgentProfile[])_document.Profiles.Clone();
            profiles[index] = updated;

            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                Profiles = profiles
            };

            _store.Save(_document);
            return (updated, rawToken);
        }
    }

    public bool RevokeProfile(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        lock (_sync)
        {
            var index = Array.FindIndex(
                _document.Profiles,
                p => string.Equals(p.Name, name.Trim(), StringComparison.OrdinalIgnoreCase));

            if (index < 0)
            {
                return false;
            }

            if (_document.Profiles[index].Revoked)
            {
                return true;
            }

            var profiles = (AgentProfile[])_document.Profiles.Clone();
            profiles[index] = profiles[index] with { Revoked = true };

            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                Profiles = profiles
            };

            _store.Save(_document);
            return true;
        }
    }

    /// <summary>
    /// Emergency killswitch: immediately revokes every active agent profile and persists policy.json.
    /// Returns the number of newly revoked profiles.
    /// </summary>
    public int RevokeAllProfiles()
    {
        lock (_sync)
        {
            var revokedCount = 0;
            var updated = new AgentProfile[_document.Profiles.Length];
            for (var i = 0; i < _document.Profiles.Length; i++)
            {
                var p = _document.Profiles[i];
                if (!p.Revoked)
                {
                    updated[i] = p with { Revoked = true };
                    revokedCount++;
                }
                else
                {
                    updated[i] = p;
                }
            }

            if (revokedCount > 0)
            {
                _document = _document with
                {
                    UpdatedAt = DateTimeOffset.UtcNow,
                    Profiles = updated
                };
                _store.Save(_document);
            }

            return revokedCount;
        }
    }

    public TelegramSettings GetTelegramSettings()
    {
        lock (_sync)
        {
            return _document.Telegram ?? new TelegramSettings(Enabled: false, ChatId: null);
        }
    }

    public TelegramSettings UpdateTelegramSettings(bool enabled, string? chatId)
    {
        var normalizedChat = string.IsNullOrWhiteSpace(chatId) ? null : chatId.Trim();
        lock (_sync)
        {
            var settings = new TelegramSettings(enabled, normalizedChat);
            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                Telegram = settings
            };
            _store.Save(_document);
            return settings;
        }
    }

    public string? GetPublicBaseUrl()
    {
        lock (_sync)
        {
            return _document.PublicBaseUrl;
        }
    }

    public string? UpdatePublicBaseUrl(string? publicBaseUrl)
    {
        string? normalized = null;
        if (!string.IsNullOrWhiteSpace(publicBaseUrl))
        {
            var trimmed = publicBaseUrl.Trim().TrimEnd('/');
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
                (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
            {
                throw new ArgumentException("Public base URL must be a valid http:// or https:// URL.", nameof(publicBaseUrl));
            }

            normalized = trimmed;
        }

        lock (_sync)
        {
            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                PublicBaseUrl = normalized
            };
            _store.Save(_document);
            return normalized;
        }
    }

    public int GetApprovalTimeoutSeconds()
    {
        lock (_sync)
        {
            return Math.Clamp(_document.ApprovalTimeoutSeconds <= 0 ? 180 : _document.ApprovalTimeoutSeconds, 15, 600);
        }
    }

    public bool HasAdminPassword()
    {
        lock (_sync)
        {
            return _document.AdminPassword is not null &&
                   !string.IsNullOrWhiteSpace(_document.AdminPassword.SaltBase64) &&
                   !string.IsNullOrWhiteSpace(_document.AdminPassword.HashBase64);
        }
    }

    public void SetAdminPassword(string password)
    {
        if (string.IsNullOrEmpty(password) || password.Length < 8)
        {
            throw new ArgumentException("Master password must be at least 8 characters (12+ recommended).", nameof(password));
        }

        if (password.Length > 1024)
        {
            throw new ArgumentException("Master password must not exceed 1024 characters.", nameof(password));
        }

        var salt = VaultCrypto.GenerateRandomBytes(VaultCrypto.SaltSizeBytes);
        byte[] derived = VaultCrypto.DeriveKeyFromPassphrase(password, salt, VaultCrypto.Pbkdf2Iterations);
        try
        {
            var record = new AdminPasswordHash(
                Algorithm: "PBKDF2-SHA512",
                Iterations: VaultCrypto.Pbkdf2Iterations,
                SaltBase64: Convert.ToBase64String(salt),
                HashBase64: Convert.ToBase64String(derived),
                UpdatedAt: DateTimeOffset.UtcNow);

            lock (_sync)
            {
                _document = _document with
                {
                    UpdatedAt = DateTimeOffset.UtcNow,
                    AdminPassword = record
                };
                _store.Save(_document);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    public void ClearAdminPassword()
    {
        lock (_sync)
        {
            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                AdminPassword = null
            };
            _store.Save(_document);
        }
    }

    public bool VerifyAdminPassword(string? password)
    {
        if (string.IsNullOrEmpty(password) || password.Length > 1024)
        {
            return false;
        }

        AdminPasswordHash? stored;
        lock (_sync)
        {
            stored = _document.AdminPassword;
        }

        if (stored is null ||
            !string.Equals(stored.Algorithm, "PBKDF2-SHA512", StringComparison.Ordinal) ||
            stored.Iterations < 100_000)
        {
            return false;
        }

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(stored.SaltBase64);
            expectedHash = Convert.FromBase64String(stored.HashBase64);
        }
        catch (FormatException)
        {
            return false;
        }

        if (salt.Length < 16 || expectedHash.Length != VaultCrypto.KeySizeBytes)
        {
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(expectedHash);
            return false;
        }

        byte[] candidateHash = VaultCrypto.DeriveKeyFromPassphrase(password, salt, stored.Iterations);
        try
        {
            return CryptographicOperations.FixedTimeEquals(candidateHash, expectedHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateHash);
            CryptographicOperations.ZeroMemory(expectedHash);
            CryptographicOperations.ZeroMemory(salt);
        }
    }

    private static readonly HashSet<string> DefaultBlockedLocalExecCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "sh.exe", "bash", "bash.exe", "zsh", "dash", "fish", "csh", "tcsh", "ksh", "busybox",
        "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
        "env", "printenv", "set"
    };

    public bool IsExecCommandAllowed(AgentProfile profile, string command)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (!profile.AllowExec || profile.Revoked || string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        if (profile.AllowedExecCommands is null || profile.AllowedExecCommands.Length == 0)
        {
            return true;
        }

        var basename = Path.GetFileName(command.Trim());
        return profile.AllowedExecCommands.Any(
            c => string.Equals(c, basename, StringComparison.OrdinalIgnoreCase));
    }

    public bool IsLocalExecCommandAllowed(AgentProfile profile, string command)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (!profile.AllowLocalExec || profile.Revoked || string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        var basename = Path.GetFileName(command.Trim());
        if (string.IsNullOrWhiteSpace(basename))
        {
            return false;
        }

        if (profile.AllowedExecCommands is { Length: > 0 })
        {
            return profile.AllowedExecCommands.Any(
                c => string.Equals(c, basename, StringComparison.OrdinalIgnoreCase));
        }

        // When no explicit allowlist is configured, block interactive shells and env dumpers by default
        // to prevent trivial secret exfiltration (e.g. `sh -c 'echo $SECRET | rev'` or `printenv`).
        return !DefaultBlockedLocalExecCommands.Contains(basename);
    }

    public bool DeleteProfile(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        lock (_sync)
        {
            var remaining = _document.Profiles
                .Where(p => !string.Equals(p.Name, name.Trim(), StringComparison.OrdinalIgnoreCase))
                .ToArray();

            if (remaining.Length == _document.Profiles.Length)
            {
                return false;
            }

            _document = _document with
            {
                UpdatedAt = DateTimeOffset.UtcNow,
                Profiles = remaining
            };

            _rateWindows.Remove(name.Trim());
            _store.Save(_document);
            return true;
        }
    }

    public IReadOnlyList<AgentProfile> ListProfiles(bool includeRevoked = true)
    {
        lock (_sync)
        {
            IEnumerable<AgentProfile> query = _document.Profiles;
            if (!includeRevoked)
            {
                query = query.Where(static p => !p.Revoked);
            }

            return query.OrderBy(static p => p.Name, StringComparer.Ordinal).ToArray();
        }
    }

    public AgentProfile? GetProfile(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        lock (_sync)
        {
            return _document.Profiles.FirstOrDefault(
                p => string.Equals(p.Name, name.Trim(), StringComparison.OrdinalIgnoreCase));
        }
    }

    /// <summary>
    /// Authenticates a bearer token via SHA-256 hashing and constant-time comparison across all
    /// profiles without short-circuiting on the first match.
    /// </summary>
    public AgentProfile? AuthenticateToken(string? rawToken)
    {
        if (string.IsNullOrWhiteSpace(rawToken))
        {
            return null;
        }

        var tokenBytes = System.Text.Encoding.UTF8.GetBytes(rawToken.Trim());
        byte[] candidateHash;
        try
        {
            candidateHash = SHA256.HashData(tokenBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }

        AgentProfile[] snapshot;
        lock (_sync)
        {
            snapshot = _document.Profiles;
        }

        AgentProfile? matched = null;
        try
        {
            foreach (var profile in snapshot)
            {
                if (string.IsNullOrEmpty(profile.TokenHashSha256) || profile.TokenHashSha256.Length != 64)
                {
                    continue;
                }

                byte[] storedHash;
                try
                {
                    storedHash = Convert.FromHexString(profile.TokenHashSha256);
                }
                catch (FormatException)
                {
                    continue;
                }

                var isMatch = CryptographicOperations.FixedTimeEquals(candidateHash, storedHash);
                if (isMatch && !profile.Revoked)
                {
                    matched = profile;
                }
            }

            return matched;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateHash);
        }
    }

    public bool HasScopeAccess(AgentProfile profile, SecretMetadata secret)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(secret);
        return HasScopeAccess(profile, secret.Scopes);
    }

    public bool HasScopeAccess(AgentProfile profile, IEnumerable<string> secretScopes)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.Revoked || profile.Scopes is null || profile.Scopes.Length == 0 || secretScopes is null)
        {
            return false;
        }

        var profileScopes = new HashSet<string>(profile.Scopes, StringComparer.OrdinalIgnoreCase);
        return secretScopes.Any(s => !string.IsNullOrWhiteSpace(s) && profileScopes.Contains(s.Trim()));
    }

    /// <summary>
    /// Checks action-level capability for a profile (before checking specific secrets).
    /// </summary>
    public AuditDecision AuthorizeAction(AgentProfile profile, string action)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (profile.Revoked)
        {
            return AuditDecision.DenyPolicy;
        }

        return action.ToLowerInvariant() switch
        {
            "list" or "audit_summary" or "request_secret" => AuditDecision.Allow,
            "http" => profile.AllowHttp ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            "exec" => profile.AllowExec ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            "local_exec" => profile.AllowLocalExec ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            "get" => profile.AllowRawRead ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            _ => AuditDecision.DenyPolicy
        };
    }

    /// <summary>
    /// Enforces profile status, scope intersection, and action-level / secret-level policy.
    /// Scope isolation is evaluated before raw-read policy so out-of-scope secret flags are never leaked.
    /// </summary>
    public AuditDecision AuthorizeSecretAccess(AgentProfile profile, SecretMetadata secret, string action)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(secret);

        if (profile.Revoked)
        {
            return AuditDecision.DenyPolicy;
        }

        if (!HasScopeAccess(profile, secret))
        {
            return AuditDecision.DenyScope;
        }

        return action.ToLowerInvariant() switch
        {
            "list" => AuditDecision.Allow,
            "http" => profile.AllowHttp ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            "exec" => profile.AllowExec ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            "local_exec" => profile.AllowLocalExec && secret.AllowLocalExec ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            "get" => profile.AllowRawRead && secret.AllowRawRead ? AuditDecision.Allow : AuditDecision.DenyPolicy,
            _ => AuditDecision.DenyPolicy
        };
    }

    public bool TryConsumeRateLimit(AgentProfile profile, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return TryConsumeRateLimit(profile.Name, profile.MaxRequestsPerMinute, now);
    }

    /// <summary>
    /// Enforces a 60-second sliding-window request limit per agent profile.
    /// A limit of 0 disables rate limiting for that profile.
    /// </summary>
    public bool TryConsumeRateLimit(string profileName, int maxRequestsPerMinute, DateTimeOffset? now = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(profileName);

        if (maxRequestsPerMinute == 0)
        {
            return true;
        }

        if (maxRequestsPerMinute < 0)
        {
            return false;
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var windowStart = timestamp.AddMinutes(-1);

        lock (_sync)
        {
            if (!_rateWindows.TryGetValue(profileName, out var queue))
            {
                queue = new Queue<DateTimeOffset>();
                _rateWindows[profileName] = queue;
            }

            while (queue.Count > 0 && queue.Peek() <= windowStart)
            {
                queue.Dequeue();
            }

            if (queue.Count >= maxRequestsPerMinute)
            {
                return false;
            }

            queue.Enqueue(timestamp);
            return true;
        }
    }
}
