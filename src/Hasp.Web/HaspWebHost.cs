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
    string Version = "0.3.0",
    string? PublicBaseUrl = null,
    bool EnableRemoteBroker = true,
    IBrokerRpcDispatcher? BrokerDispatcher = null,
    BitwardenSecretResolver? BitwardenResolver = null,
    ApprovalCoordinator? Approvals = null,
    SecretRequestCoordinator? SecretRequests = null,
    TelegramNotifier? TelegramNotifier = null,
    bool AllowGeneratedAdminToken = true);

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
        var adminToken = !string.IsNullOrWhiteSpace(opts.AdminToken)
            ? opts.AdminToken.Trim()
            : (opts.AllowGeneratedAdminToken && !policy.HasAdminPassword() ? GenerateAdminToken() : string.Empty);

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

        ConfigureMiddlewareAndRoutes(app, vault, policy, auditLog, adminToken, opts, displayBind);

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
        HaspWebOptions options,
        string bindAddress)
    {
        var version = options.Version;
        var bwResolver = options.BitwardenResolver ?? new BitwardenSecretResolver(vault);
        var approvals = options.Approvals;
        var secretRequests = options.SecretRequests;
        var telegramNotifier = options.TelegramNotifier;
        var brokerDispatcher = options.BrokerDispatcher;
        var embeddedAssets = LoadEmbeddedAssets();
        var authFailLock = new Lock();
        var failedAuthWindows = new Dictionary<string, Queue<DateTimeOffset>>(StringComparer.Ordinal);
        var globalFailedAuthWindow = new Queue<DateTimeOffset>();
        var failedLoginWindows = new Dictionary<string, Queue<DateTimeOffset>>(StringComparer.Ordinal);
        var globalFailedLoginWindow = new Queue<DateTimeOffset>();
        const int maxFailedAuthPerMinute = 20;
        const int maxGlobalFailedAuthPerMinute = 200;
        const int maxFailedLoginPerMinute = 5;
        const int maxGlobalFailedLoginPerMinute = 50;
        const long maxBrokerRpcBytes = 1024 * 1024; // 1 MiB strict cap on remote agent RPC

        var sessionLock = new Lock();
        var adminSessions = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        var adminSessionLifetime = TimeSpan.FromHours(12);
        const int maxConcurrentSessions = 64;

        static string HashSessionToken(string rawToken)
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes(rawToken);
            try
            {
                return Convert.ToHexStringLower(SHA256.HashData(bytes));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        (string Token, DateTimeOffset ExpiresAt) IssueAdminSession()
        {
            var randomBytes = VaultCrypto.GenerateRandomBytes(24);
            string rawToken;
            try
            {
                rawToken = "hsp_sess_" + VaultCrypto.ToBase64Url(randomBytes);
            }
            finally
            {
                VaultCrypto.ZeroMemory(randomBytes);
            }

            var hash = HashSessionToken(rawToken);
            var now = DateTimeOffset.UtcNow;
            var expiresAt = now.Add(adminSessionLifetime);

            lock (sessionLock)
            {
                foreach (var k in adminSessions.Where(kv => kv.Value <= now).Select(kv => kv.Key).ToArray())
                {
                    adminSessions.Remove(k);
                }

                while (adminSessions.Count >= maxConcurrentSessions)
                {
                    var oldestKey = adminSessions.OrderBy(kv => kv.Value).First().Key;
                    adminSessions.Remove(oldestKey);
                }

                adminSessions[hash] = expiresAt;
            }

            return (rawToken, expiresAt);
        }

        bool IsValidAdminSession(string? candidateToken)
        {
            if (string.IsNullOrWhiteSpace(candidateToken) ||
                !candidateToken.StartsWith("hsp_sess_", StringComparison.Ordinal))
            {
                return false;
            }

            var hash = HashSessionToken(candidateToken.Trim());
            var now = DateTimeOffset.UtcNow;
            lock (sessionLock)
            {
                if (!adminSessions.TryGetValue(hash, out var expiresAt))
                {
                    return false;
                }

                if (expiresAt <= now)
                {
                    adminSessions.Remove(hash);
                    return false;
                }

                return true;
            }
        }

        bool RevokeAdminSession(string? candidateToken)
        {
            if (string.IsNullOrWhiteSpace(candidateToken))
            {
                return false;
            }

            var hash = HashSessionToken(candidateToken.Trim());
            lock (sessionLock)
            {
                return adminSessions.Remove(hash);
            }
        }

        void RevokeOtherAdminSessions(string? keepToken)
        {
            var keepHash = string.IsNullOrWhiteSpace(keepToken) ? null : HashSessionToken(keepToken.Trim());
            lock (sessionLock)
            {
                foreach (var k in adminSessions.Keys.ToArray())
                {
                    if (keepHash is null || !string.Equals(k, keepHash, StringComparison.Ordinal))
                    {
                        adminSessions.Remove(k);
                    }
                }
            }
        }

        bool IsAdminAuthorized(HttpRequest req)
        {
            var supplied = ExtractBearerToken(req);
            if (string.IsNullOrWhiteSpace(supplied))
            {
                return false;
            }

            if (IsValidAdminSession(supplied))
            {
                return true;
            }

            return !string.IsNullOrWhiteSpace(adminToken) && VaultCrypto.FixedTimeEqualsUtf8(supplied, adminToken);
        }

        bool IsLoginRateLimited(string ipKey)
        {
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddMinutes(-1);
            lock (authFailLock)
            {
                while (globalFailedLoginWindow.Count > 0 && globalFailedLoginWindow.Peek() <= cutoff)
                {
                    globalFailedLoginWindow.Dequeue();
                }

                if (globalFailedLoginWindow.Count >= maxGlobalFailedLoginPerMinute)
                {
                    return true;
                }

                if (!failedLoginWindows.TryGetValue(ipKey, out var q))
                {
                    return false;
                }

                while (q.Count > 0 && q.Peek() <= cutoff)
                {
                    q.Dequeue();
                }

                return q.Count >= maxFailedLoginPerMinute;
            }
        }

        void RecordFailedLogin(string ipKey)
        {
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddMinutes(-1);
            lock (authFailLock)
            {
                while (globalFailedLoginWindow.Count > 0 && globalFailedLoginWindow.Peek() <= cutoff)
                {
                    globalFailedLoginWindow.Dequeue();
                }

                globalFailedLoginWindow.Enqueue(now);

                if (!failedLoginWindows.TryGetValue(ipKey, out var q))
                {
                    q = new Queue<DateTimeOffset>();
                    failedLoginWindows[ipKey] = q;
                }

                while (q.Count > 0 && q.Peek() <= cutoff)
                {
                    q.Dequeue();
                }

                q.Enqueue(now);
            }
        }

        static string GetClientIpKey(HttpContext ctx)
        {
            var remoteIp = ctx.Connection.RemoteIpAddress;
            var remoteStr = remoteIp?.ToString() ?? "unknown";
            // Trust CF-Connecting-IP only when the direct TCP peer is loopback or private LAN/container (e.g. cloudflared).
            if (remoteIp is not null && HostPolicy.IsBlockedInternalAddress(remoteIp))
            {
                var cfIp = ctx.Request.Headers["CF-Connecting-IP"].FirstOrDefault()?.Trim();
                if (!string.IsNullOrWhiteSpace(cfIp) && cfIp.Length <= 64)
                {
                    return "cf:" + cfIp;
                }
            }

            return remoteStr;
        }

        bool IsAuthRateLimited(string ipKey)
        {
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddMinutes(-1);
            lock (authFailLock)
            {
                while (globalFailedAuthWindow.Count > 0 && globalFailedAuthWindow.Peek() <= cutoff)
                {
                    globalFailedAuthWindow.Dequeue();
                }

                if (globalFailedAuthWindow.Count >= maxGlobalFailedAuthPerMinute)
                {
                    return true;
                }

                if (!failedAuthWindows.TryGetValue(ipKey, out var q))
                {
                    return false;
                }

                while (q.Count > 0 && q.Peek() <= cutoff)
                {
                    q.Dequeue();
                }

                return q.Count >= maxFailedAuthPerMinute;
            }
        }

        void RecordFailedAuth(string ipKey)
        {
            var now = DateTimeOffset.UtcNow;
            var cutoff = now.AddMinutes(-1);
            lock (authFailLock)
            {
                while (globalFailedAuthWindow.Count > 0 && globalFailedAuthWindow.Peek() <= cutoff)
                {
                    globalFailedAuthWindow.Dequeue();
                }

                globalFailedAuthWindow.Enqueue(now);

                if (!failedAuthWindows.TryGetValue(ipKey, out var q))
                {
                    q = new Queue<DateTimeOffset>();
                    failedAuthWindows[ipKey] = q;
                }

                while (q.Count > 0 && q.Peek() <= cutoff)
                {
                    q.Dequeue();
                }

                q.Enqueue(now);
            }
        }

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

                var ipKey = GetClientIpKey(context);
                if (IsAuthRateLimited(ipKey))
                {
                    context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                    await WriteJsonAsync(context.Response, new { error = "Too many failed authentication attempts. Try again in one minute." }).ConfigureAwait(false);
                    return;
                }

                if (!IsAdminAuthorized(context.Request))
                {
                    RecordFailedAuth(ipKey);
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    await WriteJsonAsync(context.Response, new { error = "Unauthorized: missing, invalid, or expired admin session." }).ConfigureAwait(false);
                    return;
                }

                if (!HasValidCsrfHeader(context.Request))
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    await WriteJsonAsync(context.Response, new { error = $"Forbidden: missing required {CsrfHeaderName}: {CsrfHeaderValue} header." }).ConfigureAwait(false);
                    return;
                }
            }
            else if (context.Request.Path.StartsWithSegments("/broker", StringComparison.OrdinalIgnoreCase) ||
                     context.Request.Path.StartsWithSegments("/request-api", StringComparison.OrdinalIgnoreCase) ||
                     context.Request.Path.StartsWithSegments("/auth", StringComparison.OrdinalIgnoreCase))
            {
                context.Response.Headers["Cache-Control"] = "no-store";
                context.Response.Headers["Pragma"] = "no-cache";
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

        // Admin auth endpoints (Master Password -> ephemeral in-memory session token).
        app.MapGet("/auth/mode", () => Results.Json(new
        {
            passwordEnabled = policy.HasAdminPassword(),
            tokenAuthEnabled = !string.IsNullOrWhiteSpace(adminToken)
        }, HaspJson.Compact));

        app.MapPost("/auth/login", async (HttpRequest req) =>
        {
            if (!HasValidCsrfHeader(req))
            {
                return Results.Json(
                    new { error = $"Forbidden: missing required {CsrfHeaderName}: {CsrfHeaderValue} header." },
                    HaspJson.Compact,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            if (!policy.HasAdminPassword())
            {
                return Results.Json(
                    new { error = "Master password login is not configured. Use the admin session token or run 'hasp admin set-password'." },
                    HaspJson.Compact,
                    statusCode: StatusCodes.Status400BadRequest);
            }

            var ipKey = GetClientIpKey(req.HttpContext);
            if (IsLoginRateLimited(ipKey))
            {
                return Results.Json(
                    new { error = "Too many failed master password attempts. Try again in one minute." },
                    HaspJson.Compact,
                    statusCode: StatusCodes.Status429TooManyRequests);
            }

            var body = await ReadJsonAsync<AdminLoginRequest>(req).ConfigureAwait(false);
            if (body is null || string.IsNullOrEmpty(body.Password))
            {
                RecordFailedLogin(ipKey);
                return Results.Json(new { error = "Master password is required." }, HaspJson.Compact, statusCode: StatusCodes.Status400BadRequest);
            }

            if (!policy.VerifyAdminPassword(body.Password))
            {
                RecordFailedLogin(ipKey);
                auditLog.Append("admin", "auth.login", AuditDecision.DenyPolicy, note: $"Invalid master password from {ipKey}");
                return Results.Json(new { error = "Invalid master password." }, HaspJson.Compact, statusCode: StatusCodes.Status401Unauthorized);
            }

            var (sessionToken, expiresAt) = IssueAdminSession();
            auditLog.Append("admin", "auth.login", AuditDecision.Allow, note: $"Master password login succeeded (expires={expiresAt:O})");
            return Results.Json(new { token = sessionToken, expiresAt }, HaspJson.Compact);
        });

        app.MapPost("/auth/logout", (HttpRequest req) =>
        {
            if (!HasValidCsrfHeader(req))
            {
                return Results.Json(
                    new { error = $"Forbidden: missing required {CsrfHeaderName}: {CsrfHeaderValue} header." },
                    HaspJson.Compact,
                    statusCode: StatusCodes.Status403Forbidden);
            }

            var supplied = ExtractBearerToken(req);
            var revoked = RevokeAdminSession(supplied);
            if (revoked)
            {
                auditLog.Append("admin", "auth.logout", AuditDecision.Allow, note: "Admin web session revoked on lock/logout.");
            }

            return Results.Json(new { loggedOut = true, revoked }, HaspJson.Compact);
        });

        // One-time secret request SPA route (/request/{token})
        var indexAsset = embeddedAssets["/"];
        app.MapGet("/request/{token}", async (HttpContext ctx) =>
        {
            ctx.Response.ContentType = indexAsset.ContentType;
            ctx.Response.Headers["Cache-Control"] = "no-store";
            await ctx.Response.Body.WriteAsync(indexAsset.Bytes, ctx.RequestAborted).ConfigureAwait(false);
        });

        // Remote agent broker RPC endpoint (for remote hosts over HTTPS / Cloudflare Tunnel + Access).
        // Authenticated strictly via per-agent HASP_TOKEN; admin methods are never accepted here.
        if (options.EnableRemoteBroker && brokerDispatcher is not null)
        {
            app.MapPost("/broker/rpc", async (HttpRequest req, CancellationToken ct) =>
            {
                var ipKey = GetClientIpKey(req.HttpContext);
                if (IsAuthRateLimited(ipKey))
                {
                    return Results.Json(
                        new BrokerRpcResponse(null, false, Error: new BrokerRpcError("rate_limited", "Too many failed authentication attempts. Try again in one minute.", AuditDecision.DenyRateLimit)),
                        HaspJson.Compact,
                        statusCode: StatusCodes.Status429TooManyRequests);
                }

                if (req.ContentLength.HasValue && req.ContentLength.Value > maxBrokerRpcBytes)
                {
                    return Results.Json(
                        new BrokerRpcResponse(null, false, Error: new BrokerRpcError("payload_too_large", "Broker RPC payload exceeds 1 MiB limit.")),
                        HaspJson.Compact,
                        statusCode: StatusCodes.Status413PayloadTooLarge);
                }

                if (!HasValidCsrfHeader(req))
                {
                    return Results.Json(
                        new BrokerRpcResponse(null, false, Error: new BrokerRpcError("forbidden", $"Missing required {CsrfHeaderName}: {CsrfHeaderValue} header.")),
                        HaspJson.Compact,
                        statusCode: StatusCodes.Status403Forbidden);
                }

                var agentToken = ExtractBearerToken(req);
                if (string.IsNullOrWhiteSpace(agentToken))
                {
                    RecordFailedAuth(ipKey);
                    return Results.Json(
                        new BrokerRpcResponse(null, false, Error: new BrokerRpcError("unauthorized", "Missing agent Bearer token.", AuditDecision.DenyPolicy)),
                        HaspJson.Compact,
                        statusCode: StatusCodes.Status401Unauthorized);
                }

                var body = await ReadJsonAsync<RemoteBrokerRpcRequest>(req).ConfigureAwait(false);
                if (body is null || string.IsNullOrWhiteSpace(body.Method))
                {
                    return Results.Json(
                        new BrokerRpcResponse(null, false, Error: new BrokerRpcError("invalid_request", "RPC method is required.")),
                        HaspJson.Compact,
                        statusCode: StatusCodes.Status400BadRequest);
                }

                var cfEmail = req.Headers["CF-Access-Authenticated-User-Email"].FirstOrDefault();
                var rpcResp = await brokerDispatcher.DispatchAgentRpcAsync(
                    body.Id,
                    agentToken,
                    body.Method,
                    body.Params,
                    cfEmail,
                    ct).ConfigureAwait(false);

                if (!rpcResp.Ok && rpcResp.Error?.Code == "unauthorized")
                {
                    RecordFailedAuth(ipKey);
                }

                var statusCode = rpcResp.Ok
                    ? StatusCodes.Status200OK
                    : (rpcResp.Error?.Code == "unauthorized" ? StatusCodes.Status401Unauthorized : StatusCodes.Status200OK);

                return Results.Json(rpcResp, HaspJson.Compact, statusCode: statusCode);
            });
        }

        // One-time secret request API (fnox MCP style; capability is the 192-bit single-use token).
        app.MapGet("/request-api/{token}", (string token, HttpRequest req) =>
        {
            var ipKey = GetClientIpKey(req.HttpContext);
            if (IsAuthRateLimited(ipKey))
            {
                return Results.Json(new { error = "Too many invalid token requests. Try again in one minute." }, HaspJson.Compact, statusCode: StatusCodes.Status429TooManyRequests);
            }

            if (secretRequests is null)
            {
                return NotFound("Secret requests are not enabled.");
            }

            var session = secretRequests.GetSession(token);
            if (session is null)
            {
                RecordFailedAuth(ipKey);
                return NotFound("Secret request not found or expired.");
            }

            return Results.Json(new
            {
                session.SecretName,
                session.AgentProfile,
                session.Reason,
                session.Description,
                session.Scopes,
                session.AllowedHosts,
                session.AllowedMethods,
                session.AllowedPaths,
                session.EnvVarName,
                session.ReplaceExisting,
                session.Status,
                session.ExpiresAt,
                session.StoredBackend
            }, HaspJson.Compact);
        });

        app.MapPost("/request-api/{token}/submit", async (string token, HttpRequest req) =>
        {
            if (!HasValidCsrfHeader(req))
            {
                return Results.Json(new { error = $"Missing {CsrfHeaderName}: {CsrfHeaderValue} header." }, HaspJson.Compact, statusCode: StatusCodes.Status403Forbidden);
            }

            if (secretRequests is null)
            {
                return NotFound("Secret requests are not enabled.");
            }

            var session = secretRequests.GetSession(token);
            if (session is null)
            {
                return NotFound("Secret request not found.");
            }

            if (session.Status != SecretRequestStatus.Pending)
            {
                return BadRequest($"This secret request is already {session.Status.ToString().ToLowerInvariant()} and cannot be reused.");
            }

            var body = await ReadJsonAsync<FulfillSecretRequestBody>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            var backend = body.Backend ?? SecretBackend.Local;
            if (backend == SecretBackend.Local && string.IsNullOrEmpty(body.Value))
            {
                return BadRequest("Secret value is required for Local vault.enc storage.");
            }

            if (backend == SecretBackend.Bitwarden && !BitwardenSecretResolver.IsValidReference(body.ExternalRef))
            {
                return BadRequest("Valid Bitwarden reference is required (e.g. bw://item-name/password or bw://item-name/fields.API_KEY).");
            }

            if (!session.ReplaceExisting && vault.GetMetadata(session.SecretName) is not null)
            {
                return BadRequest($"Secret '{session.SecretName}' was created while this page was open.");
            }

            var hosts = body.AllowedHosts ?? session.AllowedHosts;
            foreach (var pattern in hosts)
            {
                if (!HostPolicy.IsValidHostPattern(pattern))
                {
                    return BadRequest($"Invalid allowed host pattern '{pattern}'.");
                }
            }

            var methods = body.AllowedMethods ?? session.AllowedMethods;
            var paths = body.AllowedPaths ?? session.AllowedPaths;

            // Validate all fields BEFORE consuming the single-use token so a typo doesn't burn the link.
            try
            {
                NameValidation.NormalizeAllowedMethods(methods);
                NameValidation.NormalizeAllowedPaths(paths);
                NameValidation.ValidateEnvVarName(body.EnvVarName ?? session.EnvVarName);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }

            // Consume single-use token atomically before writing so concurrent submits cannot duplicate.
            var consumed = secretRequests.TryComplete(token, backend);
            if (consumed is null)
            {
                return BadRequest("This secret request was already used or expired.");
            }

            try
            {
                var meta = vault.SetSecret(
                    name: session.SecretName,
                    value: body.Value ?? string.Empty,
                    description: body.Description ?? session.Description,
                    scopes: session.Scopes,
                    allowedHosts: hosts,
                    allowRawRead: false,
                    envVarName: body.EnvVarName ?? session.EnvVarName,
                    tags: null,
                    backend: backend,
                    externalRef: body.ExternalRef,
                    allowedMethods: methods,
                    allowedPaths: paths,
                    requireApproval: body.RequireApproval ?? false,
                    allowApprovalRawRead: body.AllowApprovalRawRead ?? false,
                    allowLocalExec: body.AllowLocalExec ?? false);

                auditLog.Append(
                    agentProfile: "human-request-page",
                    action: "secret_request_fulfilled",
                    decision: AuditDecision.Allow,
                    secretName: meta.Name,
                    note: $"Requested by {session.AgentProfile}; stored in {backend}");

                return Results.Json(new { saved = true, secret = meta }, HaspJson.Compact);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/request-api/{token}/decline", (string token, HttpRequest req) =>
        {
            if (!HasValidCsrfHeader(req))
            {
                return Results.Json(new { error = $"Missing {CsrfHeaderName}: {CsrfHeaderValue} header." }, HaspJson.Compact, statusCode: StatusCodes.Status403Forbidden);
            }

            if (secretRequests is null)
            {
                return NotFound("Secret requests are not enabled.");
            }

            var declined = secretRequests.TryDecline(token);
            if (declined is null)
            {
                return BadRequest("Secret request not found or already closed.");
            }

            auditLog.Append(
                agentProfile: "human-request-page",
                action: "secret_request_declined",
                decision: AuditDecision.DenyApproval,
                secretName: declined.SecretName,
                note: $"Declined request from {declined.AgentProfile}");

            return Results.Json(new { declined = true, status = declined.Status }, HaspJson.Compact);
        });

        app.MapPost("/api/admin/password", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<UpdateAdminPasswordRequest>(req).ConfigureAwait(false);
            if (body is null || string.IsNullOrEmpty(body.NewPassword))
            {
                return BadRequest("New master password is required.");
            }

            if (policy.HasAdminPassword())
            {
                if (string.IsNullOrEmpty(body.CurrentPassword) || !policy.VerifyAdminPassword(body.CurrentPassword))
                {
                    auditLog.Append("admin", "admin.password_change", AuditDecision.DenyPolicy, note: "Current master password verification failed.");
                    return Results.Json(new { error = "Current master password is incorrect." }, HaspJson.Compact, statusCode: StatusCodes.Status401Unauthorized);
                }
            }

            try
            {
                policy.SetAdminPassword(body.NewPassword);
                RevokeOtherAdminSessions(ExtractBearerToken(req));
                auditLog.Append("admin", "admin.password_change", AuditDecision.Allow, note: "Master password updated via web console; other sessions revoked.");
                return Results.Json(new { updated = true }, HaspJson.Compact);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        // Health
        app.MapGet("/api/health", () =>
        {
            var chain = auditLog.VerifyChain(vault.GetAuditAnchor());
            var pendingApprovals = approvals?.List(pendingOnly: true).Count ?? 0;
            return Results.Json(new
            {
                status = "ok",
                version,
                bindAddress,
                publicBaseUrl = policy.GetPublicBaseUrl(),
                remoteBrokerEnabled = options.EnableRemoteBroker && brokerDispatcher is not null,
                secretsCount = vault.Count,
                profilesCount = policy.ListProfiles(includeRevoked: true).Count,
                pendingApprovalsCount = pendingApprovals,
                telegramEnabled = policy.GetTelegramSettings().Enabled,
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

            var backend = body.Backend ?? SecretBackend.Local;
            if (backend == SecretBackend.Local && string.IsNullOrEmpty(body.Value))
            {
                return BadRequest("Secret value is required when backend is Local.");
            }

            if (backend == SecretBackend.Bitwarden && !BitwardenSecretResolver.IsValidReference(body.ExternalRef))
            {
                return BadRequest("Valid Bitwarden reference is required (e.g. bw://item-name/password or bw://item-name/fields.API_KEY).");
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
                    value: body.Value ?? string.Empty,
                    description: body.Description ?? string.Empty,
                    scopes: body.Scopes,
                    allowedHosts: body.AllowedHosts,
                    allowRawRead: body.AllowRawRead ?? false,
                    envVarName: body.EnvVarName,
                    tags: body.Tags,
                    backend: backend,
                    externalRef: body.ExternalRef,
                    allowedMethods: body.AllowedMethods,
                    allowedPaths: body.AllowedPaths,
                    requireApproval: body.RequireApproval ?? false,
                    allowApprovalRawRead: body.AllowApprovalRawRead ?? false,
                    allowLocalExec: body.AllowLocalExec ?? false);

                auditLog.Append(
                    agentProfile: "admin",
                    action: "secret_set",
                    decision: AuditDecision.Allow,
                    secretName: meta.Name,
                    note: $"Stored via web console (backend={meta.Backend})");

                return Results.Json(meta, HaspJson.Compact, statusCode: StatusCodes.Status201Created);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPatch("/api/secrets/{name}", async (string name, HttpRequest req) =>
        {
            var body = await ReadJsonAsync<UpdateSecretPolicyRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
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
                var validated = NameValidation.ValidateSecretName(name);
                var updated = vault.UpdateSecretPolicy(
                    name: validated,
                    description: body.Description,
                    scopes: body.Scopes,
                    allowedHosts: body.AllowedHosts,
                    allowedMethods: body.AllowedMethods,
                    allowedPaths: body.AllowedPaths,
                    envVarName: body.EnvVarName,
                    clearEnvVarName: body.EnvVarName is not null && string.IsNullOrWhiteSpace(body.EnvVarName),
                    tags: body.Tags,
                    allowRawRead: body.AllowRawRead,
                    requireApproval: body.RequireApproval,
                    allowApprovalRawRead: body.AllowApprovalRawRead,
                    allowLocalExec: body.AllowLocalExec);

                auditLog.Append(
                    agentProfile: "admin",
                    action: "secret_policy_update",
                    decision: AuditDecision.Allow,
                    secretName: updated.Name,
                    note: $"Updated policy via web console (localExec={updated.AllowLocalExec}, ask={updated.RequireApproval})");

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
                    maxRequestsPerMinute: body.MaxRequestsPerMinute ?? 60,
                    allowedExecCommands: body.AllowedExecCommands,
                    allowLocalExec: body.AllowLocalExec ?? false);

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

        app.MapPost("/api/profiles/revoke-all", () =>
        {
            var count = policy.RevokeAllProfiles();
            auditLog.Append(
                agentProfile: "admin",
                action: "profile_revoke_all",
                decision: AuditDecision.Allow,
                note: $"Emergency killswitch via web console (revoked={count})");

            return Results.Json(new { revokedCount = count }, HaspJson.Compact);
        });

        // Human Approvals (ask & break-glass ask_raw)
        app.MapGet("/api/approvals", (HttpRequest req) =>
        {
            var pendingOnly = string.Equals(req.Query["pendingOnly"].FirstOrDefault(), "true", StringComparison.OrdinalIgnoreCase);
            var list = approvals?.List(pendingOnly) ?? [];
            return Results.Json(list, HaspJson.Compact);
        });

        app.MapPost("/api/approvals/{id}/decide", async (string id, HttpRequest req) =>
        {
            if (approvals is null)
            {
                return NotFound("Approval coordinator is not enabled.");
            }

            var body = await ReadJsonAsync<ApprovalDecisionBody>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            var cfEmail = req.Headers["CF-Access-Authenticated-User-Email"].FirstOrDefault();
            var decidedBy = string.IsNullOrWhiteSpace(cfEmail) ? "web-admin" : $"web:{cfEmail}";
            var updated = approvals.Decide(id, body.Approve, decidedBy);
            if (updated is null)
            {
                return NotFound($"Approval request '{id}' not found.");
            }

            auditLog.Append(
                agentProfile: decidedBy,
                action: body.Approve ? "approval.approve" : "approval.deny",
                decision: AuditDecision.Allow,
                secretName: updated.SecretName,
                note: $"id={updated.Id} isRawRead={updated.IsRawRead} status={updated.Status}");

            return Results.Json(updated, HaspJson.Compact);
        });

        // Settings: Bitwarden Free + Optional Telegram + Public Base URL
        app.MapGet("/api/settings", () =>
        {
            var tg = policy.GetTelegramSettings();
            return Results.Json(new
            {
                publicBaseUrl = policy.GetPublicBaseUrl(),
                approvalTimeoutSeconds = policy.GetApprovalTimeoutSeconds(),
                telegram = new
                {
                    enabled = tg.Enabled,
                    chatId = tg.ChatId,
                    hasBotToken = vault.HasSystemSecret(TelegramNotifier.BotTokenSystemSecretKey)
                },
                bitwarden = new
                {
                    hasStoredSession = vault.HasSystemSecret(BitwardenSecretResolver.SessionSystemSecretKey)
                }
            }, HaspJson.Compact);
        });

        app.MapPost("/api/settings/public-url", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<PublicUrlRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            try
            {
                var updated = policy.UpdatePublicBaseUrl(body.PublicBaseUrl);
                auditLog.Append("admin", "settings.public_url", AuditDecision.Allow, note: $"url={updated ?? "(local)"}");
                return Results.Json(new { publicBaseUrl = updated }, HaspJson.Compact);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/api/settings/telegram", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<UpdateTelegramRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            if (body.ClearBotToken == true)
            {
                vault.RemoveSystemSecret(TelegramNotifier.BotTokenSystemSecretKey);
            }
            else if (!string.IsNullOrWhiteSpace(body.BotToken))
            {
                vault.SetSystemSecret(TelegramNotifier.BotTokenSystemSecretKey, body.BotToken.Trim());
            }

            var existing = policy.GetTelegramSettings();
            var chatId = body.ChatId is not null ? body.ChatId : existing.ChatId;
            var enabled = body.Enabled ?? existing.Enabled;

            if (enabled && (string.IsNullOrWhiteSpace(chatId) || !vault.HasSystemSecret(TelegramNotifier.BotTokenSystemSecretKey)))
            {
                return BadRequest("Both Telegram bot token and chat ID are required to enable Telegram notifications.");
            }

            var updated = policy.UpdateTelegramSettings(enabled, chatId);
            auditLog.Append("admin", "settings.telegram", AuditDecision.Allow, note: $"enabled={updated.Enabled}");

            return Results.Json(new
            {
                enabled = updated.Enabled,
                chatId = updated.ChatId,
                hasBotToken = vault.HasSystemSecret(TelegramNotifier.BotTokenSystemSecretKey)
            }, HaspJson.Compact);
        });

        app.MapPost("/api/settings/telegram/test", async (CancellationToken ct) =>
        {
            if (telegramNotifier is null)
            {
                await using var temp = new TelegramNotifier(vault, policy, approvals ?? new ApprovalCoordinator(), auditLog);
                var (ok, msg) = await temp.SendTestMessageAsync(ct).ConfigureAwait(false);
                return ok ? Results.Json(new { ok, message = msg }, HaspJson.Compact) : BadRequest(msg);
            }

            var (sent, detail) = await telegramNotifier.SendTestMessageAsync(ct).ConfigureAwait(false);
            return sent ? Results.Json(new { ok = sent, message = detail }, HaspJson.Compact) : BadRequest(detail);
        });

        app.MapGet("/api/bitwarden/status", async (CancellationToken ct) =>
        {
            var status = await bwResolver.GetStatusAsync(ct).ConfigureAwait(false);
            return Results.Json(status, HaspJson.Compact);
        });

        app.MapGet("/api/bitwarden/items", async (HttpRequest req, CancellationToken ct) =>
        {
            try
            {
                var search = req.Query["search"].FirstOrDefault();
                var items = await bwResolver.ListItemSummariesAsync(search, ct).ConfigureAwait(false);
                return Results.Json(items, HaspJson.Compact);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return BadRequest(ex.Message);
            }
        });

        app.MapPost("/api/bitwarden/session", async (HttpRequest req) =>
        {
            var body = await ReadJsonAsync<BitwardenSessionRequest>(req).ConfigureAwait(false);
            if (body is null)
            {
                return BadRequest("Invalid JSON request body.");
            }

            if (body.Clear == true)
            {
                vault.RemoveSystemSecret(BitwardenSecretResolver.SessionSystemSecretKey);
                bwResolver.ClearCache();
                auditLog.Append("admin", "bitwarden.session.clear", AuditDecision.Allow);
                return Results.Json(new { hasStoredSession = false }, HaspJson.Compact);
            }

            if (string.IsNullOrWhiteSpace(body.Session))
            {
                return BadRequest("BW_SESSION value is required.");
            }

            vault.SetSystemSecret(BitwardenSecretResolver.SessionSystemSecretKey, body.Session.Trim());
            bwResolver.ClearCache();
            auditLog.Append("admin", "bitwarden.session.set", AuditDecision.Allow);
            return Results.Json(new { hasStoredSession = true }, HaspJson.Compact);
        });

        app.MapPost("/api/bitwarden/sync", async (CancellationToken ct) =>
        {
            try
            {
                await bwResolver.SyncAsync(ct).ConfigureAwait(false);
                auditLog.Append("admin", "bitwarden.sync", AuditDecision.Allow);
                return Results.Json(new { synced = true }, HaspJson.Compact);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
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
            var verification = auditLog.VerifyChain(vault.GetAuditAnchor());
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

    private static string? ExtractBearerToken(HttpRequest request)
    {
        var authHeader = request.Headers.Authorization.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(authHeader) ||
            !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return authHeader["Bearer ".Length..].Trim();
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

    private sealed record AdminLoginRequest(string Password);

    private sealed record UpdateAdminPasswordRequest(string? CurrentPassword, string NewPassword);

    private sealed record SetSecretRequest(
        string Name,
        string? Value,
        string? Description,
        string[]? Scopes,
        string[]? AllowedHosts,
        bool? AllowRawRead,
        string? EnvVarName,
        string[]? Tags,
        SecretBackend? Backend,
        string? ExternalRef,
        string[]? AllowedMethods,
        string[]? AllowedPaths,
        bool? RequireApproval,
        bool? AllowApprovalRawRead,
        bool? AllowLocalExec);

    private sealed record RotateSecretRequest(string Value);

    private sealed record UpdateSecretPolicyRequest(
        string? Description,
        string[]? Scopes,
        string[]? AllowedHosts,
        string[]? AllowedMethods,
        string[]? AllowedPaths,
        string? EnvVarName,
        string[]? Tags,
        bool? AllowRawRead,
        bool? RequireApproval,
        bool? AllowApprovalRawRead,
        bool? AllowLocalExec);

    private sealed record CreateProfileRequest(
        string Name,
        string[]? Scopes,
        bool? AllowHttp,
        bool? AllowExec,
        bool? AllowRawRead,
        int? MaxRequestsPerMinute,
        string[]? AllowedExecCommands,
        bool? AllowLocalExec);

    private sealed record RemoteBrokerRpcRequest(
        string? Id,
        string Method,
        JsonElement? Params);

    private sealed record FulfillSecretRequestBody(
        SecretBackend? Backend,
        string? Value,
        string? ExternalRef,
        string? Description,
        string[]? AllowedHosts,
        string[]? AllowedMethods,
        string[]? AllowedPaths,
        string? EnvVarName,
        bool? RequireApproval,
        bool? AllowApprovalRawRead,
        bool? AllowLocalExec);

    private sealed record ApprovalDecisionBody(bool Approve);

    private sealed record PublicUrlRequest(string? PublicBaseUrl);

    private sealed record UpdateTelegramRequest(
        bool? Enabled,
        string? ChatId,
        string? BotToken,
        bool? ClearBotToken);

    private sealed record BitwardenSessionRequest(string? Session, bool? Clear);

    private sealed record ExportRequest(
        string? Format,
        string? Passphrase,
        string? Scope);

    private sealed record ImportRequest(
        string BundleBase64,
        string Passphrase,
        bool? Overwrite);
}
