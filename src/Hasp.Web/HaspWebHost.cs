using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Hasp.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Hasp.Web;

public sealed record HaspWebOptions(
    string ListenAddress = "127.0.0.1:8443",
    bool AllowNonLoopback = false,
    string? AdminToken = null,
    string Version = "0.1.0");

public sealed class HaspWebServer : IAsyncDisposable
{
    public WebApplication App { get; }
    public string ListenUrl { get; }
    public string BaseUrl => ListenUrl;
    public string ListenAddress { get; }
    public string AdminToken { get; }

    internal HaspWebServer(WebApplication app, string listenUrl, string listenAddress, string adminToken)
    {
        App = app;
        ListenUrl = listenUrl;
        ListenAddress = listenAddress;
        AdminToken = adminToken;
    }

    public Task StopAsync(CancellationToken cancellationToken = default) =>
        App.StopAsync(cancellationToken);

    public async ValueTask DisposeAsync()
    {
        try
        {
            await App.StopAsync().ConfigureAwait(false);
        }
        catch
        {
            // Ignore shutdown races during disposal.
        }

        await App.DisposeAsync().ConfigureAwait(false);
    }
}

public static class HaspWebHost
{
    public const string CsrfHeaderName = "X-Hasp-Request";
    public const string CsrfHeaderValue = "1";
    public const string ContentSecurityPolicy =
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'";

    private const long MaxRequestBodyBytes = 10 * 1024 * 1024; // 10 MiB

    private static readonly Dictionary<string, (string ResourceSuffix, string ContentType)> StaticAssets =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["/"] = ("wwwroot.index.html", "text/html; charset=utf-8"),
            ["/index.html"] = ("wwwroot.index.html", "text/html; charset=utf-8"),
            ["/app.css"] = ("wwwroot.app.css", "text/css; charset=utf-8"),
            ["/app.js"] = ("wwwroot.app.js", "application/javascript; charset=utf-8"),
            ["/logo.svg"] = ("wwwroot.logo.svg", "image/svg+xml; charset=utf-8"),
        };

    public static (string Host, int Port) ValidateListenAddress(string listenAddress, bool unsafeAllowNonLoopback)
    {
        if (string.IsNullOrWhiteSpace(listenAddress))
        {
            throw new ArgumentException("Listen address must not be empty.", nameof(listenAddress));
        }

        var trimmed = listenAddress.Trim();
        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["http://".Length..];
        }
        else if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException(
                "Hasp.Web listens on plain HTTP over loopback; terminate TLS via reverse proxy if needed.",
                nameof(listenAddress));
        }

        trimmed = trimmed.TrimEnd('/');

        string host;
        int port;

        if (trimmed.StartsWith('['))
        {
            var closeIdx = trimmed.IndexOf(']');
            if (closeIdx <= 1 || closeIdx + 2 > trimmed.Length || trimmed[closeIdx + 1] != ':')
            {
                throw new ArgumentException(
                    $"Invalid IPv6 listen address '{listenAddress}'. Expected '[host]:port'.",
                    nameof(listenAddress));
            }

            host = trimmed[1..closeIdx];
            if (!int.TryParse(trimmed[(closeIdx + 2)..], out port) || port < 0 || port > 65535)
            {
                throw new ArgumentException($"Invalid port in listen address '{listenAddress}'.", nameof(listenAddress));
            }
        }
        else
        {
            var colonIdx = trimmed.LastIndexOf(':');
            if (colonIdx <= 0 || colonIdx == trimmed.Length - 1)
            {
                throw new ArgumentException(
                    $"Invalid listen address '{listenAddress}'. Expected 'host:port' (for example '127.0.0.1:8443').",
                    nameof(listenAddress));
            }

            host = trimmed[..colonIdx];
            if (!int.TryParse(trimmed[(colonIdx + 1)..], out port) || port < 0 || port > 65535)
            {
                throw new ArgumentException($"Invalid port in listen address '{listenAddress}'.", nameof(listenAddress));
            }
        }

        if (!unsafeAllowNonLoopback && !HostPolicy.IsLoopbackHost(host))
        {
            throw new InvalidOperationException(
                $"Refusing to bind Hasp web console to non-loopback host '{host}'. Bind to 127.0.0.1 / [::1] / localhost, or explicitly pass --unsafe-allow-non-loopback.");
        }

        return (host, port);
    }

    public static string GenerateAdminToken()
    {
        var randomBytes = VaultCrypto.GenerateRandomBytes(24);
        try
        {
            return "hsp_admin_" + VaultCrypto.ToBase64Url(randomBytes);
        }
        finally
        {
            VaultCrypto.ZeroMemory(randomBytes);
        }
    }

    public static (WebApplication App, string AdminToken, string Host, int Port) BuildWebApplication(
        VaultStore vault,
        PolicyEngine policy,
        AgenticAuditLog auditLog,
        HaspWebOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(auditLog);

        var opts = options ?? new HaspWebOptions();
        var (host, port) = ValidateListenAddress(opts.ListenAddress, opts.AllowNonLoopback);
        var adminToken = string.IsNullOrWhiteSpace(opts.AdminToken)
            ? GenerateAdminToken()
            : opts.AdminToken.Trim();

        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.SetMinimumLevel(LogLevel.Warning);

        builder.Services.ConfigureHttpJsonOptions(json =>
        {
            json.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
            json.SerializerOptions.PropertyNameCaseInsensitive = true;
            foreach (var conv in HaspJson.Compact.Converters)
            {
                json.SerializerOptions.Converters.Add(conv);
            }
        });

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = MaxRequestBodyBytes;

            if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                kestrel.ListenLocalhost(port);
            }
            else if (IPAddress.TryParse(host, out var ip))
            {
                kestrel.Listen(ip, port);
            }
            else if (host is "*" or "0.0.0.0")
            {
                kestrel.ListenAnyIP(port);
            }
            else
            {
                var ips = Dns.GetHostAddresses(host);
                if (ips.Length == 0)
                {
                    throw new InvalidOperationException($"Could not resolve bind host '{host}'.");
                }

                kestrel.Listen(ips[0], port);
            }
        });

        var app = builder.Build();
        var displayBind = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";

        ConfigureMiddlewareAndRoutes(app, vault, policy, auditLog, adminToken, opts.Version, displayBind);

        return (app, adminToken, host, port);
    }

    public static async Task<HaspWebServer> StartAsync(
        VaultStore vault,
        PolicyEngine policy,
        AgenticAuditLog auditLog,
        HaspWebOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var (app, adminToken, host, port) = BuildWebApplication(vault, policy, auditLog, options);
        await app.StartAsync(cancellationToken).ConfigureAwait(false);

        var server = app.Services.GetRequiredService<IServer>();
        var addresses = server.Features.Get<IServerAddressesFeature>()?.Addresses;
        var baseUrl = addresses?.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            var formattedHost = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
            baseUrl = $"http://{formattedHost}:{port}";
        }

        baseUrl = baseUrl.TrimEnd('/');
        var uri = new Uri(baseUrl);
        var listenAddr = uri.Host.Contains(':', StringComparison.Ordinal)
            ? $"[{uri.Host}]:{uri.Port}"
            : $"{uri.Host}:{uri.Port}";

        return new HaspWebServer(app, baseUrl, listenAddr, adminToken);
    }

    private static void ConfigureMiddlewareAndRoutes(
        WebApplication app,
        VaultStore vault,
        PolicyEngine policy,
        AgenticAuditLog auditLog,
        string adminToken,
        string version,
        string bindAddress)
    {
        var embeddedAssets = LoadEmbeddedAssets();

        // Security headers + API auth/CSRF gate on every request.
        app.Use(async (context, next) =>
        {
            context.Response.Headers["Content-Security-Policy"] = ContentSecurityPolicy;
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            context.Response.Headers["X-Frame-Options"] = "DENY";

            if (context.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase))
            {
                context.Response.Headers["Cache-Control"] = "no-store";
                context.Response.Headers["Pragma"] = "no-cache";

                if (!IsAuthorized(context.Request, adminToken))
                {
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    await WriteJsonAsync(context.Response, new { error = "Unauthorized: missing or invalid admin bearer token." }).ConfigureAwait(false);
                    return;
                }

                if (!HasValidCsrfHeader(context.Request))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    await WriteJsonAsync(context.Response, new { error = $"Forbidden: missing required {CsrfHeaderName}: {CsrfHeaderValue} header." }).ConfigureAwait(false);
                    return;
                }
            }

            await next(context).ConfigureAwait(false);
        });

        // Embedded SPA static routes.
        foreach (var (route, asset) in embeddedAssets)
        {
            var captured = asset;
            app.MapGet(route, async (HttpContext ctx) =>
            {
                ctx.Response.ContentType = captured.ContentType;
                ctx.Response.Headers["Cache-Control"] = "no-cache";
                await ctx.Response.Body.WriteAsync(captured.Bytes, ctx.RequestAborted).ConfigureAwait(false);
            });
        }

        // Health
        app.MapGet("/api/health", () =>
        {
            var chain = auditLog.VerifyChain();
            return Results.Json(new
            {
                status = "ok",
                version,
                bindAddress,
                secretsCount = vault.Count,
                profilesCount = policy.ListProfiles(includeRevoked: true).Count,
                chainValid = chain.IsValid
            }, HaspJson.Compact);
        });

        // Secrets CRUD (write-only values, never returned)
        app.MapGet("/api/secrets", (HttpRequest req) =>
        {
            try
            {
                var scope = req.Query["scope"].FirstOrDefault();
                var list = vault.ListMetadata(string.IsNullOrWhiteSpace(scope) ? null : scope);
                return Results.Json(list, HaspJson.Compact);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/api/secrets", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<SetSecretRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            if (string.IsNullOrWhiteSpace(body.Name))
            {
                return BadRequest("Secret name is required.");
            }

            if (string.IsNullOrEmpty(body.Value))
            {
                return BadRequest("Secret value is required.");
            }

            if (body.AllowedHosts is not null)
            {
                foreach (var pattern in body.AllowedHosts)
                {
                    if (!HostPolicy.IsValidHostPattern(pattern))
                    {
                        return BadRequest($"Invalid allowed host pattern '{pattern}'.");
                    }
                }
            }

            try
            {
                var meta = vault.SetSecret(
                    name: body.Name.Trim(),
                    value: body.Value,
                    description: body.Description ?? string.Empty,
                    scopes: body.Scopes,
                    allowedHosts: body.AllowedHosts,
                    allowRawRead: body.AllowRawRead ?? false,
                    envVarName: body.EnvVarName,
                    tags: body.Tags);

                auditLog.Append(
                    agentProfile: "admin",
                    action: "secret_set",
                    decision: AuditDecision.Allow,
                    secretName: meta.Name,
                    note: "Stored via web console");

                return Results.Json(meta, HaspJson.Compact, statusCode: StatusCodes.Status201Created);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapDelete("/api/secrets/{name}", (string name) =>
        {
            try
            {
                var validated = NameValidation.ValidateSecretName(name);
                var removed = vault.RemoveSecret(validated);
                if (!removed)
                {
                    return NotFound($"Secret '{validated}' not found.");
                }

                auditLog.Append(
                    agentProfile: "admin",
                    action: "secret_remove",
                    decision: AuditDecision.Allow,
                    secretName: validated,
                    note: "Removed via web console");

                return Results.Json(new { deleted = true, name = validated }, HaspJson.Compact);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/api/secrets/{name}/rotate", async (string name, HttpRequest req) =>
        {
            var body = await ReadJsonAsync<RotateSecretRequest>(req).ConfigureAwait(false);
            if (body is null || string.IsNullOrEmpty(body.Value))
            {
                return BadRequest("New secret value is required.");
            }

            try
            {
                var validated = NameValidation.ValidateSecretName(name);
                var updated = vault.RotateSecret(validated, body.Value);

                auditLog.Append(
                    agentProfile: "admin",
                    action: "secret_rotate",
                    decision: AuditDecision.Allow,
                    secretName: updated.Name,
                    note: $"Rotation #{updated.RotationCount} via web console");

                return Results.Json(updated, HaspJson.Compact);
            }
            catch (KeyNotFoundException ex)
            {
                return NotFound(ex.Message);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        // Agent Profiles
        app.MapGet("/api/profiles", () =>
        {
            var profiles = policy.ListProfiles(includeRevoked: true);
            return Results.Json(profiles, HaspJson.Compact);
        });

        app.MapPost("/api/profiles", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<CreateProfileRequest>(req).ConfigureAwait(false);
            if (body is null || string.IsNullOrWhiteSpace(body.Name))
            {
                return BadRequest("Profile name is required.");
            }

            try
            {
                var scopes = body.Scopes is { Length: > 0 } ? body.Scopes : ["shared"];
                var (profile, rawToken) = policy.CreateProfile(
                    name: body.Name.Trim(),
                    scopes: scopes,
                    allowHttp: body.AllowHttp ?? true,
                    allowExec: body.AllowExec ?? false,
                    allowRawRead: body.AllowRawRead ?? false,
                    maxRequestsPerMinute: body.MaxRequestsPerMinute ?? 60);

                auditLog.Append(
                    agentProfile: "admin",
                    action: "profile_add",
                    decision: AuditDecision.Allow,
                    note: $"Created profile '{profile.Name}' (scopes: {string.Join(",", profile.Scopes)})");

                return Results.Json(
                    new { profile, token = rawToken },
                    HaspJson.Compact,
                    statusCode: StatusCodes.Status201Created);
            }
            catch (InvalidOperationException ex)
            {
                return Results.Json(new { error = ex.Message }, HaspJson.Compact, statusCode: StatusCodes.Status409Conflict);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/api/profiles/{name}/revoke", (string name) =>
        {
            try
            {
                var validated = NameValidation.ValidateProfileName(name);
                var revoked = policy.RevokeProfile(validated);
                if (!revoked)
                {
                    return NotFound($"Profile '{validated}' not found.");
                }

                auditLog.Append(
                    agentProfile: "admin",
                    action: "profile_revoke",
                    decision: AuditDecision.Allow,
                    note: $"Revoked profile '{validated}' via web console");

                return Results.Json(new { revoked = true, name = validated }, HaspJson.Compact);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        // Agentic Audit
        app.MapGet("/api/audit", (HttpRequest req) =>
        {
            var agent = req.Query["agent"].FirstOrDefault();
            var secret = req.Query["secret"].FirstOrDefault();
            var action = req.Query["action"].FirstOrDefault();
            var decisionStr = req.Query["decision"].FirstOrDefault();
            var limitStr = req.Query["limit"].FirstOrDefault();

            AuditDecision? decision = null;
            if (!string.IsNullOrWhiteSpace(decisionStr))
            {
                if (!Enum.TryParse<AuditDecision>(decisionStr, ignoreCase: true, out var parsedDecision))
                {
                    return BadRequest($"Invalid decision filter '{decisionStr}'.");
                }

                decision = parsedDecision;
            }

            int? limit = null;
            if (!string.IsNullOrWhiteSpace(limitStr))
            {
                if (!int.TryParse(limitStr, out var parsedLimit) || parsedLimit < 1 || parsedLimit > 5000)
                {
                    return BadRequest("Limit must be an integer between 1 and 5000.");
                }

                limit = parsedLimit;
            }

            var events = auditLog.Query(new AuditQueryFilter(
                AgentProfile: string.IsNullOrWhiteSpace(agent) ? null : agent,
                SecretName: string.IsNullOrWhiteSpace(secret) ? null : secret,
                Decision: decision,
                Action: string.IsNullOrWhiteSpace(action) ? null : action,
                Limit: limit));

            return Results.Json(events, HaspJson.Compact);
        });

        app.MapGet("/api/audit/verify", () =>
        {
            var verification = auditLog.VerifyChain();
            return Results.Json(verification, HaspJson.Compact);
        });

        app.MapGet("/api/audit/summary", (HttpRequest req) =>
        {
            var agent = req.Query["agent"].FirstOrDefault();
            var summary = auditLog.BuildAgenticSummary(string.IsNullOrWhiteSpace(agent) ? null : agent);
            return Results.Json(summary, HaspJson.Compact);
        });

        app.MapGet("/api/audit/export", (HttpRequest req, HttpResponse res) =>
        {
            var format = (req.Query["format"].FirstOrDefault() ?? "json").Trim().ToLowerInvariant();
            if (format == "csv")
            {
                var csv = auditLog.ExportCsv();
                res.Headers["Content-Disposition"] = "attachment; filename=\"hasp-audit.csv\"";
                return Results.Text(csv, "text/csv; charset=utf-8");
            }

            if (format == "json")
            {
                var json = auditLog.ExportJson();
                res.Headers["Content-Disposition"] = "attachment; filename=\"hasp-audit.json\"";
                return Results.Text(json, "application/json; charset=utf-8");
            }

            return BadRequest("Format must be 'json' or 'csv'.");
        });

        // Portable Export & Import
        app.MapPost("/api/export", async (HttpRequest req, HttpResponse res) =>
        {
            var body = await ReadJsonAsync<ExportRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            var format = (body.Format ?? "enc").Trim().ToLowerInvariant();
            var scope = string.IsNullOrWhiteSpace(body.Scope) ? null : body.Scope.Trim();

            try
            {
                if (format is "enc" or "encrypted")
                {
                    if (string.IsNullOrWhiteSpace(body.Passphrase))
                    {
                        return BadRequest("Passphrase is required for encrypted .hasp.enc export.");
                    }

                    var bundle = VaultExporter.ExportEncrypted(vault, body.Passphrase, scope);
                    auditLog.Append(
                        agentProfile: "admin",
                        action: "vault_export_enc",
                        decision: AuditDecision.Allow,
                        note: scope is null ? "Encrypted backup (all scopes)" : $"Encrypted backup (scope: {scope})");

                    res.Headers["Content-Disposition"] = "attachment; filename=\"hasp-backup.hasp.enc\"";
                    return Results.Bytes(bundle, "application/octet-stream");
                }

                if (format is "metadata" or "json")
                {
                    // Web UI NEVER exports plaintext secret values — strictly metadata only.
                    var metadataJson = VaultExporter.ExportJson(vault, includeValues: false, scopeFilter: scope);
                    auditLog.Append(
                        agentProfile: "admin",
                        action: "vault_export_metadata",
                        decision: AuditDecision.Allow,
                        note: scope is null ? "Metadata JSON export" : $"Metadata JSON export (scope: {scope})");

                    res.Headers["Content-Disposition"] = "attachment; filename=\"hasp-metadata.json\"";
                    return Results.Text(metadataJson, "application/json; charset=utf-8");
                }

                return BadRequest("Unsupported export format. Use 'enc' or 'metadata'.");
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/api/import", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<ImportRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            if (string.IsNullOrWhiteSpace(body.BundleBase64))
            {
                return BadRequest("Encrypted bundle content (bundleBase64) is required.");
            }

            if (string.IsNullOrWhiteSpace(body.Passphrase))
            {
                return BadRequest("Passphrase is required to decrypt backup.");
            }

            byte[] bundleBytes;
            try
            {
                bundleBytes = Convert.FromBase64String(body.BundleBase64);
            }
            catch (FormatException)
            {
                return BadRequest("Invalid base64 encoding in bundleBase64.");
            }

            try
            {
                var result = VaultExporter.ImportEncrypted(
                    vault,
                    bundleBytes,
                    body.Passphrase,
                    overwriteExisting: body.Overwrite ?? false);

                auditLog.Append(
                    agentProfile: "admin",
                    action: "vault_import_enc",
                    decision: AuditDecision.Allow,
                    note: $"Imported {result.ImportedCount}, overwritten {result.OverwrittenCount}, skipped {result.SkippedCount}");

                return Results.Json(result, HaspJson.Compact);
            }
            catch (CryptographicException ex)
            {
                auditLog.Append(
                    agentProfile: "admin",
                    action: "vault_import_enc",
                    decision: AuditDecision.Error,
                    note: "Backup decryption or integrity verification failed");

                return BadRequest($"Failed to decrypt backup: {ex.Message}");
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });
    }

    private static bool IsAuthorized(HttpRequest request, string expectedToken)
    {
        var authHeader = request.Headers.Authorization.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(authHeader) ||
            !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var supplied = authHeader["Bearer ".Length..].Trim();
        return VaultCrypto.FixedTimeEqualsUtf8(supplied, expectedToken);
    }

    private static bool HasValidCsrfHeader(HttpRequest request)
    {
        var headerVal = request.Headers[CsrfHeaderName].FirstOrDefault();
        return string.Equals(headerVal, CsrfHeaderValue, StringComparison.Ordinal);
    }

    private static async Task<T?> ReadJsonAsync<T>(HttpRequest request)
    {
        try
        {
            return await JsonSerializer.DeserializeAsync<T>(
                request.Body,
                HaspJson.Compact,
                request.HttpContext.RequestAborted).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            return default;
        }
    }

    private static Task WriteJsonAsync(HttpResponse response, object payload)
    {
        response.ContentType = "application/json; charset=utf-8";
        return JsonSerializer.SerializeAsync(response.Body, payload, HaspJson.Compact);
    }

    private static IResult BadRequest(string message) =>
        Results.Json(new { error = message }, HaspJson.Compact, statusCode: StatusCodes.Status400BadRequest);

    private static IResult NotFound(string message) =>
        Results.Json(new { error = message }, HaspJson.Compact, statusCode: StatusCodes.Status404NotFound);

    private static Dictionary<string, (byte[] Bytes, string ContentType)> LoadEmbeddedAssets()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var allNames = assembly.GetManifestResourceNames();
        var map = new Dictionary<string, (byte[] Bytes, string ContentType)>(StringComparer.OrdinalIgnoreCase);

        foreach (var (route, (suffix, contentType)) in StaticAssets)
        {
            var resName = allNames.FirstOrDefault(n => n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidOperationException($"Missing embedded web asset '{suffix}' in Hasp.Web assembly.");

            using var stream = assembly.GetManifestResourceStream(resName)
                ?? throw new InvalidOperationException($"Failed to open embedded web asset '{resName}'.");
            using var ms = new MemoryStream();
            stream.CopyTo(ms);
            map[route] = (ms.ToArray(), contentType);
        }

        return map;
    }

    private sealed record SetSecretRequest(
        string Name,
        string Value,
        string? Description,
        string[]? Scopes,
        string[]? AllowedHosts,
        bool? AllowRawRead,
        string? EnvVarName,
        string[]? Tags);

    private sealed record RotateSecretRequest(string Value);

    private sealed record CreateProfileRequest(
        string Name,
        string[]? Scopes,
        bool? AllowHttp,
        bool? AllowExec,
        bool? AllowRawRead,
        int? MaxRequestsPerMinute);

    private sealed record ExportRequest(
        string? Format,
        string? Passphrase,
        string? Scope);

    private sealed record ImportRequest(
        string BundleBase64,
        string Passphrase,
        bool? Overwrite);
}
