using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Hasp.Core;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AuditDecision
{
    Allow,
    DenyScope,
    DenyHost,
    DenyPath,
    DenyPolicy,
    DenyApproval,
    DenyRateLimit,
    Error
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SecretBackend
{
    Local,
    Bitwarden
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ApprovalStatus
{
    Pending,
    Approved,
    Denied,
    Expired
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SecretRequestStatus
{
    Pending,
    Completed,
    Declined,
    Expired
}

public sealed record AuditAnchor(
    long LastSeq,
    string LastHash,
    DateTimeOffset AnchoredAt);

public sealed record TelegramSettings(
    bool Enabled = false,
    string? ChatId = null);

public sealed record AdminPasswordHash(
    string Algorithm,
    int Iterations,
    string SaltBase64,
    string HashBase64,
    DateTimeOffset UpdatedAt);

public sealed record SecretEntry(
    string Name,
    string Value,
    string Description,
    string[] Scopes,
    string[] AllowedHosts,
    bool AllowRawRead,
    string? EnvVarName,
    string[] Tags,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    int RotationCount,
    SecretBackend Backend = SecretBackend.Local,
    string? ExternalRef = null,
    string[]? AllowedMethods = null,
    string[]? AllowedPaths = null,
    bool RequireApproval = false,
    bool AllowApprovalRawRead = false,
    bool AllowLocalExec = false)
{
    public SecretMetadata ToMetadata() => new(
        Name,
        Description,
        Scopes is null ? [] : [.. Scopes],
        AllowedHosts is null ? [] : [.. AllowedHosts],
        AllowRawRead,
        EnvVarName,
        Tags is null ? [] : [.. Tags],
        CreatedAt,
        UpdatedAt,
        RotationCount,
        Backend,
        ExternalRef,
        AllowedMethods is null ? [] : [.. AllowedMethods],
        AllowedPaths is null ? [] : [.. AllowedPaths],
        RequireApproval,
        AllowApprovalRawRead,
        AllowLocalExec);

    public override string ToString() =>
        $"SecretEntry {{ Name = {Name}, Backend = {Backend}, Value = [REDACTED], Scopes = [{string.Join(", ", Scopes ?? [])}], AllowedHosts = [{string.Join(", ", AllowedHosts ?? [])}], AllowRawRead = {AllowRawRead}, AllowLocalExec = {AllowLocalExec}, RequireApproval = {RequireApproval}, AllowApprovalRawRead = {AllowApprovalRawRead}, RotationCount = {RotationCount} }}";
}

public sealed record SecretMetadata(
    string Name,
    string Description,
    string[] Scopes,
    string[] AllowedHosts,
    bool AllowRawRead,
    string? EnvVarName,
    string[] Tags,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt,
    int RotationCount,
    SecretBackend Backend = SecretBackend.Local,
    string? ExternalRef = null,
    string[]? AllowedMethods = null,
    string[]? AllowedPaths = null,
    bool RequireApproval = false,
    bool AllowApprovalRawRead = false,
    bool AllowLocalExec = false);

public sealed record AgentProfile(
    string Name,
    string[] Scopes,
    bool AllowRawRead,
    bool AllowExec,
    bool AllowHttp,
    int MaxRequestsPerMinute,
    string TokenHashSha256,
    string TokenPrefix,
    DateTimeOffset CreatedAt,
    bool Revoked,
    string[]? AllowedExecCommands = null,
    bool AllowLocalExec = false);

public sealed record PolicyDocument(
    int Version,
    DateTimeOffset UpdatedAt,
    AgentProfile[] Profiles,
    string[] DefaultScopes,
    TelegramSettings? Telegram = null,
    string? PublicBaseUrl = null,
    int ApprovalTimeoutSeconds = 180,
    AdminPasswordHash? AdminPassword = null)
{
    public static PolicyDocument CreateDefault() => new(
        Version: 2,
        UpdatedAt: DateTimeOffset.UtcNow,
        Profiles: [],
        DefaultScopes: ["shared"],
        Telegram: new TelegramSettings(Enabled: false, ChatId: null),
        PublicBaseUrl: null,
        ApprovalTimeoutSeconds: 180,
        AdminPassword: null);
}

public sealed record AuditEvent(
    long Seq,
    DateTimeOffset Timestamp,
    string AgentProfile,
    string Action,
    string? SecretName,
    string? TargetHost,
    AuditDecision Decision,
    int RedactionsCount,
    long DurationMs,
    string PrevHash,
    string EntryHash,
    string? Note);

public sealed record AuditVerificationResult(
    bool IsValid,
    long TotalEvents,
    long? FirstBrokenSeq,
    string? ErrorMessage);

public sealed record AuditQueryFilter(
    string? AgentProfile = null,
    string? SecretName = null,
    AuditDecision? Decision = null,
    string? Action = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    int? Limit = null);

public sealed record AgentAuditStats(
    string AgentProfile,
    long TotalRequests,
    long AllowedCount,
    long DeniedCount,
    long DenyHostCount,
    long DenyScopeCount,
    long DenyPolicyCount,
    long DenyRateLimitCount,
    long ErrorCount,
    long TotalRedactions,
    double AvgDurationMs,
    DateTimeOffset? LastSeenAt);

public sealed record AuditAnomaly(
    string Severity,
    string Code,
    string AgentProfile,
    string Description,
    int Count,
    DateTimeOffset DetectedAt);

public sealed record AgenticAuditSummary(
    DateTimeOffset GeneratedAt,
    long TotalEvents,
    long TotalAllowed,
    long TotalDenied,
    long TotalRedactions,
    bool ChainValid,
    long? FirstBrokenSeq,
    AgentAuditStats[] PerAgent,
    AuditAnomaly[] Anomalies);

public sealed record HostValidationResult(
    bool IsAllowed,
    string? NormalizedHost,
    int? Port,
    string[] ResolvedIps,
    string? DenyReason);

public sealed record RedactionResult(
    string RedactedText,
    int RedactionsCount);

public sealed record VaultExportManifest(
    int FormatVersion,
    DateTimeOffset ExportedAt,
    string? ScopeFilter,
    int SecretCount,
    string[] SecretNames,
    string ChecksumSha256);

public sealed record VaultImportResult(
    int ImportedCount,
    int SkippedCount,
    int OverwrittenCount,
    string[] ImportedNames,
    string[] SkippedNames);

public static class HaspJson
{
    public static readonly JsonSerializerOptions Compact = CreateOptions(writeIndented: false);
    public static readonly JsonSerializerOptions Indented = CreateOptions(writeIndented: true);

    private static JsonSerializerOptions CreateOptions(bool writeIndented)
    {
        var opts = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            WriteIndented = writeIndented,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never
        };
        opts.Converters.Add(new JsonStringEnumConverter());
        return opts;
    }
}

public static partial class NameValidation
{
    [GeneratedRegex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex SecretNameRegex();

    [GeneratedRegex("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex ShortIdentifierRegex();

    [GeneratedRegex("^[a-zA-Z_][a-zA-Z0-9_]{0,127}$", RegexOptions.CultureInvariant)]
    private static partial Regex EnvVarRegex();

    public static string ValidateSecretName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || !SecretNameRegex().IsMatch(name))
        {
            throw new ArgumentException(
                "Secret name must be 1-128 characters matching [a-zA-Z0-9][a-zA-Z0-9._-]*.",
                nameof(name));
        }

        return name;
    }

    public static string ValidateScopeName(string scope)
    {
        if (string.IsNullOrWhiteSpace(scope))
        {
            throw new ArgumentException("Scope name must not be empty.", nameof(scope));
        }

        var normalized = scope.Trim().ToLowerInvariant();
        if (!ShortIdentifierRegex().IsMatch(normalized))
        {
            throw new ArgumentException(
                $"Scope '{scope}' must be 1-64 characters matching [a-z0-9][a-z0-9._-]*.",
                nameof(scope));
        }

        return normalized;
    }

    public static string ValidateProfileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Profile name must not be empty.", nameof(name));
        }

        var normalized = name.Trim().ToLowerInvariant();
        if (!ShortIdentifierRegex().IsMatch(normalized))
        {
            throw new ArgumentException(
                $"Profile name '{name}' must be 1-64 characters matching [a-z0-9][a-z0-9._-]*.",
                nameof(name));
        }

        return normalized;
    }

    public static string? ValidateEnvVarName(string? envVarName)
    {
        if (string.IsNullOrWhiteSpace(envVarName))
        {
            return null;
        }

        var trimmed = envVarName.Trim();
        if (!EnvVarRegex().IsMatch(trimmed))
        {
            throw new ArgumentException(
                $"Environment variable name '{envVarName}' must match [a-zA-Z_][a-zA-Z0-9_]*.",
                nameof(envVarName));
        }

        return trimmed;
    }

    public static string[] NormalizeScopes(IEnumerable<string>? scopes, bool defaultToShared = true)
    {
        var list = (scopes ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(ValidateScopeName)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(static s => s, StringComparer.Ordinal)
            .ToArray();

        if (list.Length == 0 && defaultToShared)
        {
            return ["shared"];
        }

        return list;
    }

    public static string[] NormalizeTags(IEnumerable<string>? tags)
    {
        return (tags ?? [])
            .Where(static t => !string.IsNullOrWhiteSpace(t))
            .Select(static t => t.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .OrderBy(static t => t, StringComparer.Ordinal)
            .ToArray();
    }

    public static string[] NormalizeAllowedHosts(IEnumerable<string>? hosts)
    {
        return (hosts ?? [])
            .Where(static h => !string.IsNullOrWhiteSpace(h))
            .Select(static h => h.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .OrderBy(static h => h, StringComparer.Ordinal)
            .ToArray();
    }

    public static string[] NormalizeAllowedMethods(IEnumerable<string>? methods)
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
        };

        var result = new List<string>();
        foreach (var raw in methods ?? [])
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var upper = raw.Trim().ToUpperInvariant();
            if (!allowed.Contains(upper))
            {
                throw new ArgumentException($"Unsupported HTTP method '{raw}' in allowed_methods.");
            }

            result.Add(upper);
        }

        return result
            .Distinct(StringComparer.Ordinal)
            .OrderBy(static m => m, StringComparer.Ordinal)
            .ToArray();
    }

    public static string[] NormalizeAllowedPaths(IEnumerable<string>? paths)
    {
        var result = new List<string>();
        foreach (var raw in paths ?? [])
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (!HostPolicy.IsValidPathPattern(trimmed))
            {
                throw new ArgumentException($"Invalid path pattern '{raw}' in allowed_paths. Paths must start with '/' and must not contain '..', '\\\\', '%2F', '%5C', '%2E', or '%25'.");
            }

            result.Add(trimmed);
        }

        return result
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    public static string[] NormalizeAllowedExecCommands(IEnumerable<string>? commands)
    {
        var result = new List<string>();
        foreach (var raw in commands ?? [])
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var trimmed = raw.Trim();
            if (trimmed.Contains('\0') || trimmed.Contains('/') || trimmed.Contains('\\'))
            {
                throw new ArgumentException($"Allowed exec command '{raw}' must be an executable basename without path separators.");
            }

            result.Add(trimmed);
        }

        return result
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(static c => c, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }
}
