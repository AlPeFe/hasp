namespace Hasp.Core;

public sealed record SecretRequestSession(
    string Token,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    string AgentProfile,
    string SecretName,
    string Reason,
    string Description,
    string[] Scopes,
    string[] AllowedHosts,
    string[] AllowedMethods,
    string[] AllowedPaths,
    string? EnvVarName,
    bool ReplaceExisting,
    SecretRequestStatus Status,
    DateTimeOffset? CompletedAt,
    SecretBackend? StoredBackend);

/// <summary>
/// Manages one-time <c>hasp_request_secret</c> sessions (inspired by fnox MCP elicitation).
/// An agent requests a missing secret by name and reason; the human opens the one-time local/Zero-Trust
/// URL in their browser and enters the secret directly into <c>vault.enc</c> or links a Bitwarden item.
/// The value never passes through the agent or model context.
/// </summary>
public sealed class SecretRequestCoordinator
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromMinutes(10);
    private const int MaxRetainedSessions = 100;

    private readonly Lock _sync = new();
    private readonly Dictionary<string, SecretRequestSession> _sessions = new(StringComparer.Ordinal);
    private readonly List<string> _order = [];

    public SecretRequestSession CreateRequest(
        string agentProfile,
        string secretName,
        string reason,
        string? description = null,
        IEnumerable<string>? scopes = null,
        IEnumerable<string>? allowedHosts = null,
        IEnumerable<string>? allowedMethods = null,
        IEnumerable<string>? allowedPaths = null,
        string? envVarName = null,
        bool replaceExisting = false,
        TimeSpan? ttl = null)
    {
        var validName = NameValidation.ValidateSecretName(secretName);
        var normScopes = NameValidation.NormalizeScopes(scopes, defaultToShared: true);
        var normHosts = NameValidation.NormalizeAllowedHosts(allowedHosts);
        foreach (var h in normHosts)
        {
            if (!HostPolicy.IsValidHostPattern(h))
            {
                throw new ArgumentException($"Invalid allowed host pattern '{h}'.");
            }
        }

        var normMethods = NameValidation.NormalizeAllowedMethods(allowedMethods);
        var normPaths = NameValidation.NormalizeAllowedPaths(allowedPaths);
        var validEnvVar = NameValidation.ValidateEnvVarName(envVarName);

        var safeReason = string.IsNullOrWhiteSpace(reason)
            ? "Agent requested this secret to complete a task."
            : (reason.Trim().Length > 400 ? reason.Trim()[..400] : reason.Trim());

        var safeDesc = string.IsNullOrWhiteSpace(description)
            ? string.Empty
            : (description.Trim().Length > 240 ? description.Trim()[..240] : description.Trim());

        var token = "req_" + VaultCrypto.ToBase64Url(VaultCrypto.GenerateRandomBytes(24));
        var now = DateTimeOffset.UtcNow;

        var session = new SecretRequestSession(
            Token: token,
            CreatedAt: now,
            ExpiresAt: now.Add(ttl ?? DefaultTtl),
            AgentProfile: agentProfile,
            SecretName: validName,
            Reason: safeReason,
            Description: safeDesc,
            Scopes: normScopes,
            AllowedHosts: normHosts,
            AllowedMethods: normMethods,
            AllowedPaths: normPaths,
            EnvVarName: validEnvVar,
            ReplaceExisting: replaceExisting,
            Status: SecretRequestStatus.Pending,
            CompletedAt: null,
            StoredBackend: null);

        lock (_sync)
        {
            _sessions[token] = session;
            _order.Add(token);
            PruneLocked();
        }

        return session;
    }

    public SecretRequestSession? GetSession(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            if (!_sessions.TryGetValue(token.Trim(), out var session))
            {
                return null;
            }

            if (session.Status == SecretRequestStatus.Pending && session.ExpiresAt <= now)
            {
                session = session with { Status = SecretRequestStatus.Expired };
                _sessions[session.Token] = session;
            }

            return session;
        }
    }

    public SecretRequestSession? TryComplete(string token, SecretBackend backend)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            if (!_sessions.TryGetValue(token.Trim(), out var session))
            {
                return null;
            }

            if (session.Status != SecretRequestStatus.Pending)
            {
                return null;
            }

            if (session.ExpiresAt <= now)
            {
                _sessions[session.Token] = session with { Status = SecretRequestStatus.Expired };
                return null;
            }

            var completed = session with
            {
                Status = SecretRequestStatus.Completed,
                CompletedAt = now,
                StoredBackend = backend
            };
            _sessions[session.Token] = completed;
            return completed;
        }
    }

    public SecretRequestSession? TryDecline(string token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return null;
        }

        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            if (!_sessions.TryGetValue(token.Trim(), out var session))
            {
                return null;
            }

            if (session.Status != SecretRequestStatus.Pending)
            {
                return null;
            }

            var declined = session with
            {
                Status = SecretRequestStatus.Declined,
                CompletedAt = now
            };
            _sessions[session.Token] = declined;
            return declined;
        }
    }

    public IReadOnlyList<SecretRequestSession> ListRecent()
    {
        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            var result = new List<SecretRequestSession>();
            for (var i = _order.Count - 1; i >= 0; i--)
            {
                if (!_sessions.TryGetValue(_order[i], out var s))
                {
                    continue;
                }

                if (s.Status == SecretRequestStatus.Pending && s.ExpiresAt <= now)
                {
                    s = s with { Status = SecretRequestStatus.Expired };
                    _sessions[s.Token] = s;
                }

                result.Add(s);
            }

            return result;
        }
    }

    private void PruneLocked()
    {
        while (_order.Count > MaxRetainedSessions)
        {
            var oldest = _order[0];
            _order.RemoveAt(0);
            _sessions.Remove(oldest);
        }
    }
}
