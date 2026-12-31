using System.Diagnostics;
using System.Text.Json;

namespace Hasp.Core;

public sealed record BitwardenItemSummary(
    string Id,
    string Name,
    int Type,
    string? Username,
    string[] CustomFieldNames);

public sealed record BitwardenStatusResult(
    bool Available,
    string Status,
    string? UserEmail,
    string? ServerUrl,
    bool HasStoredSession,
    string? ErrorMessage);

public interface ISecretValueResolver
{
    Task<string> ResolveAsync(SecretEntry entry, CancellationToken cancellationToken = default);
    IReadOnlyList<string> GetCachedValuesForRedaction();
}

/// <summary>
/// Resolves secrets from either Hasp's local encrypted <c>vault.enc</c> or Bitwarden Free /
/// Vaultwarden via the official <c>bw</c> CLI.
/// References use the format:
/// <list type="bullet">
///   <item><c>bw://&lt;item-id-or-name&gt;</c> (defaults to <c>login.password</c>)</item>
///   <item><c>bw://&lt;item-id-or-name&gt;/password</c></item>
///   <item><c>bw://&lt;item-id-or-name&gt;/username</c></item>
///   <item><c>bw://&lt;item-id-or-name&gt;/notes</c></item>
///   <item><c>bw://&lt;item-id-or-name&gt;/totp</c></item>
///   <item><c>bw://&lt;item-id-or-name&gt;/fields.&lt;FieldName&gt;</c></item>
/// </list>
/// The Bitwarden session key (<c>BW_SESSION</c>) is read from <see cref="VaultStore"/> encrypted system
/// secrets or the daemon's environment and passed strictly via child process environment variables,
/// never on command-line arguments.
/// </summary>
public sealed class BitwardenSecretResolver : ISecretValueResolver
{
    public const string SessionSystemSecretKey = "bw_session";

    public delegate Task<(int ExitCode, string Stdout, string Stderr)> CommandRunner(
        string[] args,
        IReadOnlyDictionary<string, string?> environment,
        CancellationToken cancellationToken);

    private readonly VaultStore _vault;
    private readonly CommandRunner _runner;
    private readonly TimeSpan _cacheTtl;
    private readonly Lock _cacheSync = new();
    private readonly Dictionary<string, (string Value, DateTimeOffset ExpiresAt)> _cache = new(StringComparer.Ordinal);

    public BitwardenSecretResolver(
        VaultStore vault,
        CommandRunner? runner = null,
        TimeSpan? cacheTtl = null)
    {
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _runner = runner ?? RunBwCliAsync;
        _cacheTtl = cacheTtl ?? TimeSpan.FromSeconds(30);
    }

    public static (string Item, string Field) ParseReference(string externalRef)
    {
        if (string.IsNullOrWhiteSpace(externalRef))
        {
            throw new ArgumentException("Bitwarden reference must not be empty.", nameof(externalRef));
        }

        var trimmed = externalRef.Trim();
        if (trimmed.StartsWith("bw://", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["bw://".Length..];
        }

        trimmed = trimmed.Trim('/');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            throw new ArgumentException("Bitwarden reference must specify an item name or UUID (e.g. bw://github-api/password).", nameof(externalRef));
        }

        var slash = trimmed.IndexOf('/');
        if (slash < 0)
        {
            return (trimmed, "password");
        }

        var item = trimmed[..slash].Trim();
        var field = trimmed[(slash + 1)..].Trim();
        if (string.IsNullOrWhiteSpace(item))
        {
            throw new ArgumentException($"Invalid Bitwarden reference '{externalRef}': item name is empty.", nameof(externalRef));
        }

        if (string.IsNullOrWhiteSpace(field))
        {
            field = "password";
        }

        return (item, field);
    }

    public static bool IsValidReference(string? externalRef)
    {
        if (string.IsNullOrWhiteSpace(externalRef))
        {
            return false;
        }

        try
        {
            var (item, field) = ParseReference(externalRef);
            if (item.Contains('\0') || field.Contains('\0'))
            {
                return false;
            }

            return field.Equals("password", StringComparison.OrdinalIgnoreCase)
                || field.Equals("username", StringComparison.OrdinalIgnoreCase)
                || field.Equals("notes", StringComparison.OrdinalIgnoreCase)
                || field.Equals("totp", StringComparison.OrdinalIgnoreCase)
                || (field.StartsWith("fields.", StringComparison.OrdinalIgnoreCase) && field.Length > "fields.".Length);
        }
        catch
        {
            return false;
        }
    }

    public async Task<string> ResolveAsync(SecretEntry entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        if (entry.Backend == SecretBackend.Local)
        {
            return entry.Value;
        }

        if (entry.Backend != SecretBackend.Bitwarden)
        {
            throw new InvalidOperationException($"Unsupported secret backend '{entry.Backend}'.");
        }

        var reference = entry.ExternalRef
            ?? throw new InvalidOperationException($"Bitwarden secret '{entry.Name}' has no ExternalRef configured.");

        var (item, field) = ParseReference(reference);
        var cacheKey = $"{item}\0{field.ToLowerInvariant()}";
        var now = DateTimeOffset.UtcNow;

        // Never cache TOTP codes because they rotate every 30s.
        var cacheable = !field.Equals("totp", StringComparison.OrdinalIgnoreCase) && _cacheTtl > TimeSpan.Zero;
        if (cacheable)
        {
            lock (_cacheSync)
            {
                if (_cache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > now)
                {
                    return cached.Value;
                }
            }
        }

        var env = BuildBwEnvironment();
        string resolved;

        if (field.Equals("totp", StringComparison.OrdinalIgnoreCase))
        {
            var (exit, stdout, stderr) = await _runner(["get", "totp", item, "--nointeraction"], env, cancellationToken).ConfigureAwait(false);
            if (exit != 0)
            {
                throw new InvalidOperationException($"Bitwarden CLI failed to get TOTP for '{entry.Name}': {SanitizeBwError(stderr)}");
            }

            resolved = stdout.Trim();
        }
        else
        {
            var (exit, stdout, stderr) = await _runner(["get", "item", item, "--nointeraction"], env, cancellationToken).ConfigureAwait(false);
            if (exit != 0)
            {
                throw new InvalidOperationException($"Bitwarden CLI failed to resolve '{entry.Name}': {SanitizeBwError(stderr)}");
            }

            resolved = ExtractFieldFromItemJson(stdout, field, entry.Name);
        }

        if (cacheable && !string.IsNullOrEmpty(resolved))
        {
            lock (_cacheSync)
            {
                _cache[cacheKey] = (resolved, DateTimeOffset.UtcNow.Add(_cacheTtl));
            }
        }

        return resolved;
    }

    public IReadOnlyList<string> GetCachedValuesForRedaction()
    {
        var now = DateTimeOffset.UtcNow;
        lock (_cacheSync)
        {
            return _cache.Values
                .Where(c => c.ExpiresAt > now && !string.IsNullOrEmpty(c.Value))
                .Select(static c => c.Value)
                .Distinct(StringComparer.Ordinal)
                .ToArray();
        }
    }

    public void ClearCache()
    {
        lock (_cacheSync)
        {
            _cache.Clear();
        }
    }

    public async Task<BitwardenStatusResult> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var hasStoredSession = _vault.HasSystemSecret(SessionSystemSecretKey);
        var env = BuildBwEnvironment();

        try
        {
            var (exit, stdout, stderr) = await _runner(["status", "--nointeraction"], env, cancellationToken).ConfigureAwait(false);
            if (exit != 0)
            {
                return new BitwardenStatusResult(false, "error", null, null, hasStoredSession, SanitizeBwError(stderr));
            }

            using var doc = JsonDocument.Parse(stdout);
            var root = doc.RootElement;
            var status = root.TryGetProperty("status", out var s) && s.ValueKind == JsonValueKind.String ? s.GetString()! : "unknown";
            var email = root.TryGetProperty("userEmail", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            var server = root.TryGetProperty("serverUrl", out var u) && u.ValueKind == JsonValueKind.String ? u.GetString() : "https://vault.bitwarden.com";

            return new BitwardenStatusResult(true, status, email, server, hasStoredSession, null);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return new BitwardenStatusResult(false, "unavailable", null, null, hasStoredSession, "Bitwarden CLI ('bw') not found in PATH. Install 'bw' to use Bitwarden Free.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new BitwardenStatusResult(false, "unavailable", null, null, hasStoredSession, ex.Message);
        }
    }

    /// <summary>
    /// Lists item metadata (ID, name, username, custom field names) from Bitwarden so operators can
    /// pick an item to link in the Web UI. Secret passwords and field values are NEVER returned.
    /// </summary>
    public async Task<IReadOnlyList<BitwardenItemSummary>> ListItemSummariesAsync(
        string? search = null,
        CancellationToken cancellationToken = default)
    {
        var env = BuildBwEnvironment();
        var args = string.IsNullOrWhiteSpace(search)
            ? new[] { "list", "items", "--nointeraction" }
            : new[] { "list", "items", "--search", search.Trim(), "--nointeraction" };

        var (exit, stdout, stderr) = await _runner(args, env, cancellationToken).ConfigureAwait(false);
        if (exit != 0)
        {
            throw new InvalidOperationException($"Bitwarden CLI list failed: {SanitizeBwError(stderr)}");
        }

        using var doc = JsonDocument.Parse(stdout);
        if (doc.RootElement.ValueKind != JsonValueKind.Array)
        {
            return [];
        }

        var items = new List<BitwardenItemSummary>();
        foreach (var elem in doc.RootElement.EnumerateArray())
        {
            var id = elem.TryGetProperty("id", out var idProp) && idProp.ValueKind == JsonValueKind.String ? idProp.GetString()! : "";
            var name = elem.TryGetProperty("name", out var nameProp) && nameProp.ValueKind == JsonValueKind.String ? nameProp.GetString()! : "";
            var type = elem.TryGetProperty("type", out var typeProp) && typeProp.ValueKind == JsonValueKind.Number ? typeProp.GetInt32() : 0;

            string? username = null;
            if (elem.TryGetProperty("login", out var login) && login.ValueKind == JsonValueKind.Object &&
                login.TryGetProperty("username", out var uProp) && uProp.ValueKind == JsonValueKind.String)
            {
                username = uProp.GetString();
            }

            var fieldNames = new List<string>();
            if (elem.TryGetProperty("fields", out var fields) && fields.ValueKind == JsonValueKind.Array)
            {
                foreach (var f in fields.EnumerateArray())
                {
                    if (f.TryGetProperty("name", out var fn) && fn.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(fn.GetString()))
                    {
                        fieldNames.Add(fn.GetString()!);
                    }
                }
            }

            items.Add(new BitwardenItemSummary(id, name, type, username, fieldNames.ToArray()));
        }

        return items.OrderBy(static i => i.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public async Task SyncAsync(CancellationToken cancellationToken = default)
    {
        var env = BuildBwEnvironment();
        var (exit, _, stderr) = await _runner(["sync", "--nointeraction"], env, cancellationToken).ConfigureAwait(false);
        if (exit != 0)
        {
            throw new InvalidOperationException($"Bitwarden sync failed: {SanitizeBwError(stderr)}");
        }

        ClearCache();
    }

    private Dictionary<string, string?> BuildBwEnvironment()
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        var storedSession = _vault.GetSystemSecret(SessionSystemSecretKey);
        if (!string.IsNullOrWhiteSpace(storedSession))
        {
            env["BW_SESSION"] = storedSession;
        }
        else
        {
            var processSession = Environment.GetEnvironmentVariable("BW_SESSION");
            if (!string.IsNullOrWhiteSpace(processSession))
            {
                env["BW_SESSION"] = processSession;
            }
        }

        return env;
    }

    private static string ExtractFieldFromItemJson(string itemJson, string field, string secretName)
    {
        using var doc = JsonDocument.Parse(itemJson);
        var root = doc.RootElement;

        if (field.Equals("password", StringComparison.OrdinalIgnoreCase))
        {
            if (root.TryGetProperty("login", out var login) && login.ValueKind == JsonValueKind.Object &&
                login.TryGetProperty("password", out var pw) && pw.ValueKind == JsonValueKind.String)
            {
                return pw.GetString()!;
            }

            throw new InvalidOperationException($"Bitwarden item for '{secretName}' has no login.password.");
        }

        if (field.Equals("username", StringComparison.OrdinalIgnoreCase))
        {
            if (root.TryGetProperty("login", out var login) && login.ValueKind == JsonValueKind.Object &&
                login.TryGetProperty("username", out var u) && u.ValueKind == JsonValueKind.String)
            {
                return u.GetString()!;
            }

            throw new InvalidOperationException($"Bitwarden item for '{secretName}' has no login.username.");
        }

        if (field.Equals("notes", StringComparison.OrdinalIgnoreCase))
        {
            if (root.TryGetProperty("notes", out var n) && n.ValueKind == JsonValueKind.String)
            {
                return n.GetString()!;
            }

            throw new InvalidOperationException($"Bitwarden item for '{secretName}' has no notes.");
        }

        if (field.StartsWith("fields.", StringComparison.OrdinalIgnoreCase))
        {
            var targetField = field["fields.".Length..];
            if (root.TryGetProperty("fields", out var fields) && fields.ValueKind == JsonValueKind.Array)
            {
                foreach (var f in fields.EnumerateArray())
                {
                    if (f.TryGetProperty("name", out var fn) && fn.ValueKind == JsonValueKind.String &&
                        string.Equals(fn.GetString(), targetField, StringComparison.OrdinalIgnoreCase) &&
                        f.TryGetProperty("value", out var fv) && fv.ValueKind == JsonValueKind.String)
                    {
                        return fv.GetString()!;
                    }
                }
            }

            throw new InvalidOperationException($"Bitwarden item for '{secretName}' has no custom field '{targetField}'.");
        }

        throw new ArgumentException($"Unsupported Bitwarden field selector '{field}'.");
    }

    private static string SanitizeBwError(string stderr)
    {
        if (string.IsNullOrWhiteSpace(stderr))
        {
            return "Bitwarden CLI returned a non-zero exit code (is 'bw' unlocked and BW_SESSION configured?).";
        }

        var firstLine = stderr.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? stderr;
        return firstLine.Length > 240 ? firstLine[..240] : firstLine;
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunBwCliAsync(
        string[] args,
        IReadOnlyDictionary<string, string?> environment,
        CancellationToken cancellationToken)
    {
        var bwPath = Environment.GetEnvironmentVariable("HASP_BW_PATH");
        if (string.IsNullOrWhiteSpace(bwPath))
        {
            bwPath = "bw";
        }

        var psi = new ProcessStartInfo
        {
            FileName = bwPath,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        foreach (var (k, v) in environment)
        {
            if (v is not null)
            {
                psi.Environment[k] = v;
            }
        }

        using var process = new Process { StartInfo = psi };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start Bitwarden CLI ('{bwPath}').");
        }

        process.StandardInput.Close();

        var stdoutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore kill race.
            }

            throw new TimeoutException("Bitwarden CLI timed out after 15 seconds.");
        }

        return (process.ExitCode, await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false));
    }
}
