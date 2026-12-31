using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Hasp.Core;

namespace Hasp.Daemon;

public sealed record BrokerResult<T>(
    bool Ok,
    T? Value,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    AuditDecision? Decision = null)
{
    public static BrokerResult<T> Success(T value) => new(true, value);

    public static BrokerResult<T> Fail(string code, string message, AuditDecision? decision = null) =>
        new(false, default, code, message, decision);
}

/// <summary>
/// Blind secret broker executing authenticated agent operations (<c>list</c>, <c>http</c>,
/// <c>exec</c>, <c>get</c>, <c>audit_summary</c>) strictly bound to server-side <see cref="PolicyEngine"/>
/// profiles, <see cref="HostPolicy"/> exfiltration defenses, <see cref="SecretRedactor"/> output
/// scrubbing, and tamper-evident <see cref="AgenticAuditLog"/> recording.
/// </summary>
public sealed partial class BrokerService : IBrokerRpcDispatcher
{
    private static readonly HashSet<string> AllowedHttpMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"
    };

    private static readonly string[] StrippedChildEnvVars =
    [
        "HASP_TOKEN",
        "VAULT_TOKEN",
        "HASP_ADMIN_TOKEN",
        "HASP_PASSPHRASE",
        "HASP_EXPORT_PASSPHRASE",
        "HASP_IMPORT_PASSPHRASE",
        "BW_SESSION",
        "HASP_CF_ACCESS_CLIENT_SECRET",
        "CF_ACCESS_CLIENT_SECRET"
    ];

    [GeneratedRegex(@"\{\{secret:([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex SecretPlaceholderRegex();

    [GeneratedRegex(@"\{\{secret:[^}]*\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex AnySecretPlaceholderRegex();

    private readonly VaultStore _vault;
    private readonly PolicyEngine _policy;
    private readonly AgenticAuditLog _audit;
    private readonly ISecretValueResolver _secretResolver;
    private readonly ApprovalCoordinator? _approvals;
    private readonly SecretRequestCoordinator? _secretRequests;
    private readonly Func<string?>? _baseUrlProvider;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>>? _dnsResolver;
    private readonly Func<HostValidationResult, HttpMessageHandler>? _httpHandlerFactory;

    public BrokerService(
        VaultStore vault,
        PolicyEngine policy,
        AgenticAuditLog audit,
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsResolver = null,
        Func<HostValidationResult, HttpMessageHandler>? httpHandlerFactory = null,
        ISecretValueResolver? secretResolver = null,
        ApprovalCoordinator? approvals = null,
        SecretRequestCoordinator? secretRequests = null,
        Func<string?>? baseUrlProvider = null)
    {
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _dnsResolver = dnsResolver;
        _httpHandlerFactory = httpHandlerFactory;
        _secretResolver = secretResolver ?? new BitwardenSecretResolver(vault);
        _approvals = approvals;
        _secretRequests = secretRequests;
        _baseUrlProvider = baseUrlProvider;
    }

    public async Task<BrokerRpcResponse> DispatchAgentRpcAsync(
        string? requestId,
        string? agentToken,
        string method,
        JsonElement? parameters,
        string? remoteCallerContext = null,
        CancellationToken cancellationToken = default)
    {
        var m = (method ?? string.Empty).Trim().ToLowerInvariant();
        try
        {
            switch (m)
            {
                case "ping":
                    return new BrokerRpcResponse(requestId, true, new { status = "ok", server = "haspd" });

                case "list":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerListRequest>(HaspJson.Compact)
                        : null;
                    return ToRpcResponse(requestId, List(agentToken, p));
                }

                case "http":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerHttpRequest>(HaspJson.Compact)
                        : null;
                    if (p is null)
                    {
                        return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", "Missing http params."));
                    }

                    return ToRpcResponse(requestId, await HttpAsync(agentToken, p, cancellationToken).ConfigureAwait(false));
                }

                case "exec":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerExecRequest>(HaspJson.Compact)
                        : null;
                    if (p is null)
                    {
                        return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", "Missing exec params."));
                    }

                    return ToRpcResponse(requestId, await ExecAsync(agentToken, p, cancellationToken).ConfigureAwait(false));
                }

                case "local_exec_lease":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerLocalExecLeaseRequest>(HaspJson.Compact)
                        : null;
                    if (p is null)
                    {
                        return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", "Missing local_exec_lease params."));
                    }

                    return ToRpcResponse(requestId, await LocalExecLeaseAsync(agentToken, p, cancellationToken).ConfigureAwait(false));
                }

                case "get":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerGetRequest>(HaspJson.Compact)
                        : null;
                    if (p is null)
                    {
                        return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", "Missing get params."));
                    }

                    return ToRpcResponse(requestId, await GetAsync(agentToken, p, cancellationToken).ConfigureAwait(false));
                }

                case "request_secret":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerRequestSecretRequest>(HaspJson.Compact)
                        : null;
                    if (p is null)
                    {
                        return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", "Missing request_secret params."));
                    }

                    return ToRpcResponse(requestId, RequestSecret(agentToken, p));
                }

                case "audit_summary":
                {
                    var p = parameters.HasValue && parameters.Value.ValueKind == JsonValueKind.Object
                        ? parameters.Value.Deserialize<BrokerAuditSummaryRequest>(HaspJson.Compact)
                        : null;
                    return ToRpcResponse(requestId, AuditSummary(agentToken, p, isAdmin: false));
                }

                default:
                    return new BrokerRpcResponse(
                        requestId,
                        false,
                        Error: new BrokerRpcError("unknown_method", $"Method '{method}' is not allowed on the agent broker endpoint."));
            }
        }
        catch (ArgumentException ex)
        {
            return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", ex.Message, AuditDecision.Error));
        }
        catch (JsonException ex)
        {
            return new BrokerRpcResponse(requestId, false, Error: new BrokerRpcError("invalid_request", $"Invalid parameters: {ex.Message}", AuditDecision.Error));
        }
    }

    private static BrokerRpcResponse ToRpcResponse<T>(string? id, BrokerResult<T> result) =>
        result.Ok
            ? new BrokerRpcResponse(id, true, result.Value)
            : new BrokerRpcResponse(id, false, Error: new BrokerRpcError(result.ErrorCode ?? "error", result.ErrorMessage ?? "Request failed.", result.Decision));

    public BrokerResult<IReadOnlyList<SecretMetadata>> List(string? token, BrokerListRequest? request = null)
    {
        var sw = Stopwatch.StartNew();
        if (!TryAuthenticateAndRateLimit(token, "list", out var profile, out var authError))
        {
            return BrokerResult<IReadOnlyList<SecretMetadata>>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        var actionDecision = _policy.AuthorizeAction(profile!, "list");
        if (actionDecision != AuditDecision.Allow)
        {
            _audit.Append(profile!.Name, "list", actionDecision, durationMs: sw.ElapsedMilliseconds, note: "Profile not permitted to list secrets.");
            return BrokerResult<IReadOnlyList<SecretMetadata>>.Fail("policy_denied", "Action 'list' is denied by policy.", actionDecision);
        }

        var items = _vault.ListMetadataForScopes(profile!.Scopes);
        if (!string.IsNullOrWhiteSpace(request?.Scope))
        {
            string normalizedScope;
            try
            {
                normalizedScope = NameValidation.ValidateScopeName(request.Scope);
            }
            catch (ArgumentException ex)
            {
                return BrokerResult<IReadOnlyList<SecretMetadata>>.Fail("invalid_request", ex.Message, AuditDecision.Error);
            }

            items = items
                .Where(m => m.Scopes.Contains(normalizedScope, StringComparer.OrdinalIgnoreCase))
                .ToArray();
        }

        _audit.Append(
            agentProfile: profile.Name,
            action: "list",
            decision: AuditDecision.Allow,
            durationMs: sw.ElapsedMilliseconds,
            note: $"count={items.Count}");

        return BrokerResult<IReadOnlyList<SecretMetadata>>.Success(items);
    }

    public async Task<BrokerResult<BrokerHttpResponse>> HttpAsync(
        string? token,
        BrokerHttpRequest request,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        if (!TryAuthenticateAndRateLimit(token, "http", out var profile, out var authError))
        {
            return BrokerResult<BrokerHttpResponse>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        var actionDecision = _policy.AuthorizeAction(profile!, "http");
        if (actionDecision != AuditDecision.Allow)
        {
            _audit.Append(profile!.Name, "http", actionDecision, durationMs: sw.ElapsedMilliseconds, note: "Profile does not allow http.");
            return BrokerResult<BrokerHttpResponse>.Fail("policy_denied", "Profile is not permitted to perform HTTP requests.", actionDecision);
        }

        if (request is null || string.IsNullOrWhiteSpace(request.Method) || string.IsNullOrWhiteSpace(request.Url))
        {
            _audit.Append(profile!.Name, "http", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Missing HTTP method or URL.");
            return BrokerResult<BrokerHttpResponse>.Fail("invalid_request", "HTTP method and url are required.", AuditDecision.Error);
        }

        var methodText = request.Method.Trim().ToUpperInvariant();
        if (!AllowedHttpMethods.Contains(methodText))
        {
            _audit.Append(profile!.Name, "http", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: $"Unsupported HTTP method '{methodText}'.");
            return BrokerResult<BrokerHttpResponse>.Fail("invalid_request", $"Unsupported HTTP method '{methodText}'.", AuditDecision.Error);
        }

        if (HasMalformedPlaceholder(request.Url) ||
            HasMalformedPlaceholder(request.Body) ||
            (request.Headers is not null && request.Headers.Any(kv => HasMalformedPlaceholder(kv.Key) || HasMalformedPlaceholder(kv.Value))))
        {
            _audit.Append(profile!.Name, "http", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Malformed secret placeholder.");
            return BrokerResult<BrokerHttpResponse>.Fail("invalid_request", "Malformed {{secret:...}} placeholder syntax.", AuditDecision.Error);
        }

        // Prevent secret injection inside URL scheme/authority (would leak secret via DNS lookup).
        if (HasPlaceholderInUrlAuthority(request.Url))
        {
            _audit.Append(profile!.Name, "http", AuditDecision.DenyHost, durationMs: sw.ElapsedMilliseconds, note: "Secret placeholders are forbidden in URL authority/host.");
            return BrokerResult<BrokerHttpResponse>.Fail("host_denied", "Secret placeholders are not allowed in the URL host or authority.", AuditDecision.DenyHost);
        }

        // Validate headers against CRLF injection before touching secrets.
        if (request.Headers is not null)
        {
            foreach (var (k, v) in request.Headers)
            {
                if (string.IsNullOrWhiteSpace(k) ||
                    k.Contains('\r') || k.Contains('\n') ||
                    (v is not null && (v.Contains('\r') || v.Contains('\n'))))
                {
                    _audit.Append(profile!.Name, "http", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Invalid header characters.");
                    return BrokerResult<BrokerHttpResponse>.Fail("invalid_request", "Headers must not contain CR or LF characters.", AuditDecision.Error);
                }
            }
        }

        var referencedNames = ExtractPlaceholderNames(request);
        var urlForValidation = SecretPlaceholderRegex().Replace(request.Url.Trim(), "hasp-placeholder");
        var safeHostForLog = TryExtractHostPort(urlForValidation);

        var resolvedSecrets = new Dictionary<string, string>(StringComparer.Ordinal);
        HostValidationResult? validatedHost = null;
        var targetPathForLog = TryExtractPath(urlForValidation);

        if (referencedNames.Count > 0)
        {
            foreach (var secretName in referencedNames)
            {
                var entry = _vault.GetSecret(secretName);
                if (entry is null)
                {
                    _audit.Append(
                        profile!.Name,
                        "http",
                        AuditDecision.DenyScope,
                        secretName: secretName,
                        targetHost: safeHostForLog,
                        durationMs: sw.ElapsedMilliseconds,
                        note: "Secret not found or outside profile scopes.");
                    return BrokerResult<BrokerHttpResponse>.Fail(
                        "scope_denied",
                        $"Secret '{secretName}' is not accessible to profile '{profile.Name}'.",
                        AuditDecision.DenyScope);
                }

                var secretDecision = _policy.AuthorizeSecretAccess(profile!, entry.ToMetadata(), "http");
                if (secretDecision != AuditDecision.Allow)
                {
                    _audit.Append(
                        profile!.Name,
                        "http",
                        secretDecision,
                        secretName: secretName,
                        targetHost: safeHostForLog,
                        durationMs: sw.ElapsedMilliseconds,
                        note: secretDecision == AuditDecision.DenyScope
                            ? "Secret is outside profile scopes."
                            : "HTTP access denied by policy.");
                    return BrokerResult<BrokerHttpResponse>.Fail(
                        secretDecision == AuditDecision.DenyScope ? "scope_denied" : "policy_denied",
                        $"Access to secret '{secretName}' denied ({secretDecision}).",
                        secretDecision);
                }

                var hostCheck = await HostPolicy.ValidateAsync(
                    urlForValidation,
                    entry.AllowedHosts,
                    _dnsResolver,
                    cancellationToken).ConfigureAwait(false);

                if (!hostCheck.IsAllowed)
                {
                    _audit.Append(
                        profile!.Name,
                        "http",
                        AuditDecision.DenyHost,
                        secretName: secretName,
                        targetHost: safeHostForLog,
                        durationMs: sw.ElapsedMilliseconds,
                        note: hostCheck.DenyReason);
                    return BrokerResult<BrokerHttpResponse>.Fail(
                        "host_denied",
                        hostCheck.DenyReason ?? $"Target host denied for secret '{secretName}'.",
                        AuditDecision.DenyHost);
                }

                var (methodPathOk, methodPathDeny) = HostPolicy.ValidateMethodAndPath(
                    urlForValidation,
                    methodText,
                    entry.AllowedMethods,
                    entry.AllowedPaths);

                if (!methodPathOk)
                {
                    _audit.Append(
                        profile!.Name,
                        "http",
                        AuditDecision.DenyPath,
                        secretName: secretName,
                        targetHost: safeHostForLog,
                        durationMs: sw.ElapsedMilliseconds,
                        note: methodPathDeny);
                    return BrokerResult<BrokerHttpResponse>.Fail(
                        "path_denied",
                        methodPathDeny ?? $"HTTP method/path denied for secret '{secretName}'.",
                        AuditDecision.DenyPath);
                }

                if (entry.RequireApproval)
                {
                    if (_approvals is null)
                    {
                        _audit.Append(
                            profile!.Name,
                            "http",
                            AuditDecision.DenyApproval,
                            secretName: secretName,
                            targetHost: safeHostForLog,
                            durationMs: sw.ElapsedMilliseconds,
                            note: "Secret requires human approval, but approval coordinator is not enabled.");
                        return BrokerResult<BrokerHttpResponse>.Fail(
                            "approval_unavailable",
                            $"Secret '{secretName}' requires human approval, which is not enabled in this mode.",
                            AuditDecision.DenyApproval);
                    }

                    var approvalTimeout = TimeSpan.FromSeconds(_policy.GetApprovalTimeoutSeconds());
                    var (approved, aprRecord) = await _approvals.RequestApprovalAsync(
                        agentProfile: profile!.Name,
                        action: "http",
                        secretName: secretName,
                        targetHost: safeHostForLog,
                        httpMethod: methodText,
                        targetPath: targetPathForLog,
                        reason: null,
                        isRawRead: false,
                        timeout: approvalTimeout,
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    if (!approved)
                    {
                        _audit.Append(
                            profile.Name,
                            "http",
                            AuditDecision.DenyApproval,
                            secretName: secretName,
                            targetHost: safeHostForLog,
                            durationMs: sw.ElapsedMilliseconds,
                            note: $"Human approval {aprRecord.Status} (id={aprRecord.Id}, by={aprRecord.DecidedBy ?? "none"}).");
                        return BrokerResult<BrokerHttpResponse>.Fail(
                            "approval_denied",
                            $"Human approval {aprRecord.Status.ToString().ToLowerInvariant()} for secret '{secretName}'.",
                            AuditDecision.DenyApproval);
                    }
                }

                string resolvedValue;
                try
                {
                    resolvedValue = await _secretResolver.ResolveAsync(entry, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _audit.Append(
                        profile!.Name,
                        "http",
                        AuditDecision.Error,
                        secretName: secretName,
                        targetHost: safeHostForLog,
                        durationMs: sw.ElapsedMilliseconds,
                        note: $"Backend resolution failed ({entry.Backend}): {ex.Message}");
                    return BrokerResult<BrokerHttpResponse>.Fail(
                        "backend_error",
                        $"Failed to resolve secret '{secretName}' from {entry.Backend}: {ex.Message}",
                        AuditDecision.Error);
                }

                validatedHost ??= hostCheck;
                resolvedSecrets[secretName] = resolvedValue;
            }
        }
        else
        {
            // No secret placeholders: still enforce strict http/https, no embedded creds, and block all internal/metadata IPs.
            var hostCheck = await ValidateNonSecretUrlAsync(urlForValidation, cancellationToken).ConfigureAwait(false);
            if (!hostCheck.IsAllowed)
            {
                _audit.Append(
                    profile!.Name,
                    "http",
                    AuditDecision.DenyHost,
                    targetHost: safeHostForLog,
                    durationMs: sw.ElapsedMilliseconds,
                    note: hostCheck.DenyReason);
                return BrokerResult<BrokerHttpResponse>.Fail(
                    "host_denied",
                    hostCheck.DenyReason ?? "Target host denied.",
                    AuditDecision.DenyHost);
            }

            validatedHost = hostCheck;
        }

        var secretNamesLabel = referencedNames.Count == 0 ? null : string.Join(",", referencedNames);
        var targetHostLabel = validatedHost!.Port.HasValue
            ? $"{validatedHost.NormalizedHost}:{validatedHost.Port.Value}"
            : validatedHost.NormalizedHost ?? safeHostForLog;

        var redactor = BuildRedactor(resolvedSecrets.Values);
        var timeoutSeconds = Math.Clamp(
            request.TimeoutSeconds ?? IpcProtocol.DefaultHttpTimeoutSeconds,
            1,
            IpcProtocol.MaxHttpTimeoutSeconds);

        try
        {
            var finalUrl = SubstitutePlaceholders(request.Url.Trim(), resolvedSecrets);
            using var httpMessage = new HttpRequestMessage(new HttpMethod(methodText), finalUrl);

            if (request.Body is not null)
            {
                var finalBody = SubstitutePlaceholders(request.Body, resolvedSecrets);
                httpMessage.Content = new StringContent(finalBody, Encoding.UTF8);
                // Clear default text/plain header so caller's Content-Type header takes precedence if provided.
                httpMessage.Content.Headers.ContentType = null;
            }

            if (request.Headers is not null)
            {
                foreach (var (rawKey, rawVal) in request.Headers)
                {
                    var finalKey = SubstitutePlaceholders(rawKey, resolvedSecrets);
                    var finalVal = SubstitutePlaceholders(rawVal ?? string.Empty, resolvedSecrets);

                    if (finalKey.Contains('\r') || finalKey.Contains('\n') ||
                        finalVal.Contains('\r') || finalVal.Contains('\n'))
                    {
                        _audit.Append(profile!.Name, "http", AuditDecision.Error, secretNamesLabel, targetHostLabel, durationMs: sw.ElapsedMilliseconds, note: "Resolved header contained newline.");
                        return BrokerResult<BrokerHttpResponse>.Fail("invalid_request", "Resolved header value contains invalid newline characters.", AuditDecision.Error);
                    }

                    if (!httpMessage.Headers.TryAddWithoutValidation(finalKey, finalVal) &&
                        httpMessage.Content is not null)
                    {
                        httpMessage.Content.Headers.TryAddWithoutValidation(finalKey, finalVal);
                    }
                }
            }

            using var handler = _httpHandlerFactory is not null
                ? _httpHandlerFactory(validatedHost)
                : HostPolicy.CreatePinnedHttpHandler(validatedHost, TimeSpan.FromSeconds(Math.Min(10, timeoutSeconds)));

            // Defense in depth: ensure redirects stay disabled even on custom handlers if SocketsHttpHandler/HttpClientHandler.
            if (handler is SocketsHttpHandler sh)
            {
                sh.AllowAutoRedirect = false;
                sh.UseCookies = false;
            }
            else if (handler is HttpClientHandler ch)
            {
                ch.AllowAutoRedirect = false;
                ch.UseCookies = false;
            }

            using var client = new HttpClient(handler, disposeHandler: false)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

            using var response = await client.SendAsync(
                httpMessage,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token).ConfigureAwait(false);

            var statusCode = (int)response.StatusCode;

            // Strictly refuse HTTP redirects so injected secrets can never be bounced cross-origin.
            if (statusCode is >= 300 and <= 399)
            {
                var locationRaw = response.Headers.Location?.ToString()
                    ?? (response.Headers.TryGetValues("Location", out var locs) ? locs.FirstOrDefault() : null);
                var locationScrubbed = redactor.Redact(locationRaw ?? "(no location)");
                var redirectNote = $"HTTP redirect refused (status {statusCode} -> {locationScrubbed.RedactedText}).";

                _audit.Append(
                    profile!.Name,
                    "http",
                    AuditDecision.DenyHost,
                    secretName: secretNamesLabel,
                    targetHost: targetHostLabel,
                    redactionsCount: locationScrubbed.RedactionsCount,
                    durationMs: sw.ElapsedMilliseconds,
                    note: redirectNote);

                return BrokerResult<BrokerHttpResponse>.Fail(
                    "redirect_refused",
                    redirectNote,
                    AuditDecision.DenyHost);
            }

            var (rawBody, truncated) = await ReadStreamBoundedAsync(
                await response.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false),
                IpcProtocol.MaxHttpResponseBytes,
                drainOnTruncate: false,
                timeoutCts.Token).ConfigureAwait(false);

            var totalRedactions = 0;
            var scrubbedHeaders = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

            foreach (var header in response.Headers)
            {
                var vals = header.Value.Select(v =>
                {
                    var r = redactor.Redact(v);
                    totalRedactions += r.RedactionsCount;
                    return r.RedactedText;
                }).ToArray();
                scrubbedHeaders[header.Key] = vals;
            }

            foreach (var header in response.Content.Headers)
            {
                var vals = header.Value.Select(v =>
                {
                    var r = redactor.Redact(v);
                    totalRedactions += r.RedactionsCount;
                    return r.RedactedText;
                }).ToArray();
                scrubbedHeaders[header.Key] = vals;
            }

            var bodyRedaction = redactor.Redact(rawBody);
            totalRedactions += bodyRedaction.RedactionsCount;

            sw.Stop();
            _audit.Append(
                agentProfile: profile!.Name,
                action: "http",
                decision: AuditDecision.Allow,
                secretName: secretNamesLabel,
                targetHost: targetHostLabel,
                redactionsCount: totalRedactions,
                durationMs: sw.ElapsedMilliseconds,
                note: $"status={statusCode}{(truncated ? " truncated=true" : "")}");

            return BrokerResult<BrokerHttpResponse>.Success(new BrokerHttpResponse(
                Status: statusCode,
                Headers: scrubbedHeaders,
                Body: bodyRedaction.RedactedText,
                Redactions: totalRedactions,
                DurationMs: sw.ElapsedMilliseconds,
                Truncated: truncated));
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            _audit.Append(
                profile!.Name,
                "http",
                AuditDecision.Error,
                secretName: secretNamesLabel,
                targetHost: targetHostLabel,
                durationMs: sw.ElapsedMilliseconds,
                note: $"HTTP request timed out after {timeoutSeconds}s.");
            return BrokerResult<BrokerHttpResponse>.Fail("timeout", $"HTTP request timed out after {timeoutSeconds}s.", AuditDecision.Error);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            var safeMsg = redactor.Redact(ex.Message);
            _audit.Append(
                profile!.Name,
                "http",
                AuditDecision.Error,
                secretName: secretNamesLabel,
                targetHost: targetHostLabel,
                redactionsCount: safeMsg.RedactionsCount,
                durationMs: sw.ElapsedMilliseconds,
                note: safeMsg.RedactedText);
            return BrokerResult<BrokerHttpResponse>.Fail("http_error", safeMsg.RedactedText, AuditDecision.Error);
        }
    }

    public async Task<BrokerResult<BrokerExecResponse>> ExecAsync(
        string? token,
        BrokerExecRequest request,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        if (!TryAuthenticateAndRateLimit(token, "exec", out var profile, out var authError))
        {
            return BrokerResult<BrokerExecResponse>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        var actionDecision = _policy.AuthorizeAction(profile!, "exec");
        if (actionDecision != AuditDecision.Allow)
        {
            _audit.Append(profile!.Name, "exec", actionDecision, durationMs: sw.ElapsedMilliseconds, note: "Profile does not allow exec.");
            return BrokerResult<BrokerExecResponse>.Fail("policy_denied", "Profile is not permitted to execute commands (allowExec=false).", actionDecision);
        }

        if (request is null || string.IsNullOrWhiteSpace(request.Command) || request.Command.Contains('\0'))
        {
            _audit.Append(profile!.Name, "exec", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Invalid or missing command.");
            return BrokerResult<BrokerExecResponse>.Fail("invalid_request", "A valid command executable is required.", AuditDecision.Error);
        }

        if (!_policy.IsExecCommandAllowed(profile!, request.Command))
        {
            var cmdBase = Path.GetFileName(request.Command.Trim());
            _audit.Append(profile!.Name, "exec", AuditDecision.DenyPolicy, durationMs: sw.ElapsedMilliseconds, note: $"Command '{cmdBase}' not in profile allowedExecCommands.");
            return BrokerResult<BrokerExecResponse>.Fail(
                "policy_denied",
                $"Command '{cmdBase}' is not in profile '{profile.Name}' allowedExecCommands.",
                AuditDecision.DenyPolicy);
        }

        var args = request.Args ?? [];
        foreach (var arg in args)
        {
            if (arg is null || arg.Contains('\0'))
            {
                _audit.Append(profile!.Name, "exec", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Invalid null character in command arguments.");
                return BrokerResult<BrokerExecResponse>.Fail("invalid_request", "Command arguments must not be null or contain NUL bytes.", AuditDecision.Error);
            }

            if (AnySecretPlaceholderRegex().IsMatch(arg))
            {
                _audit.Append(profile!.Name, "exec", AuditDecision.DenyPolicy, durationMs: sw.ElapsedMilliseconds, note: "Attempted secret placeholder in argv.");
                return BrokerResult<BrokerExecResponse>.Fail("policy_denied", "Secrets must never be passed in command arguments; request them via 'secrets' for env injection.", AuditDecision.DenyPolicy);
            }
        }

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory) && !Directory.Exists(request.WorkingDirectory))
        {
            _audit.Append(profile!.Name, "exec", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Working directory does not exist.");
            return BrokerResult<BrokerExecResponse>.Fail("invalid_request", "Specified working directory does not exist.", AuditDecision.Error);
        }

        var requestedSecrets = (request.Secrets ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var resolvedSecrets = new List<(SecretEntry Entry, string Value)>(requestedSecrets.Length);
        foreach (var secretName in requestedSecrets)
        {
            var entry = _vault.GetSecret(secretName);
            if (entry is null)
            {
                _audit.Append(profile!.Name, "exec", AuditDecision.DenyScope, secretName: secretName, durationMs: sw.ElapsedMilliseconds, note: "Secret not found or outside profile scopes.");
                return BrokerResult<BrokerExecResponse>.Fail("scope_denied", $"Secret '{secretName}' is not accessible to profile '{profile.Name}'.", AuditDecision.DenyScope);
            }

            var secretDecision = _policy.AuthorizeSecretAccess(profile!, entry.ToMetadata(), "exec");
            if (secretDecision != AuditDecision.Allow)
            {
                _audit.Append(profile!.Name, "exec", secretDecision, secretName: secretName, durationMs: sw.ElapsedMilliseconds, note: "Secret denied for exec.");
                return BrokerResult<BrokerExecResponse>.Fail(
                    secretDecision == AuditDecision.DenyScope ? "scope_denied" : "policy_denied",
                    $"Access to secret '{secretName}' denied ({secretDecision}).",
                    secretDecision);
            }

            if (entry.RequireApproval)
            {
                if (_approvals is null)
                {
                    _audit.Append(profile!.Name, "exec", AuditDecision.DenyApproval, secretName: secretName, durationMs: sw.ElapsedMilliseconds, note: "Secret requires human approval for exec.");
                    return BrokerResult<BrokerExecResponse>.Fail("approval_unavailable", $"Secret '{secretName}' requires human approval.", AuditDecision.DenyApproval);
                }

                var approvalTimeout = TimeSpan.FromSeconds(_policy.GetApprovalTimeoutSeconds());
                var (approved, aprRecord) = await _approvals.RequestApprovalAsync(
                    agentProfile: profile!.Name,
                    action: "exec",
                    secretName: secretName,
                    targetHost: Path.GetFileName(request.Command),
                    httpMethod: null,
                    targetPath: null,
                    reason: $"exec {Path.GetFileName(request.Command)}",
                    isRawRead: false,
                    timeout: approvalTimeout,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (!approved)
                {
                    _audit.Append(profile.Name, "exec", AuditDecision.DenyApproval, secretName: secretName, durationMs: sw.ElapsedMilliseconds, note: $"Human approval {aprRecord.Status} (id={aprRecord.Id}).");
                    return BrokerResult<BrokerExecResponse>.Fail("approval_denied", $"Human approval {aprRecord.Status.ToString().ToLowerInvariant()} for secret '{secretName}'.", AuditDecision.DenyApproval);
                }
            }

            string resolvedValue;
            try
            {
                resolvedValue = await _secretResolver.ResolveAsync(entry, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _audit.Append(profile!.Name, "exec", AuditDecision.Error, secretName: secretName, durationMs: sw.ElapsedMilliseconds, note: $"Backend resolution failed ({entry.Backend}): {ex.Message}");
                return BrokerResult<BrokerExecResponse>.Fail("backend_error", $"Failed to resolve secret '{secretName}' from {entry.Backend}: {ex.Message}", AuditDecision.Error);
            }

            resolvedSecrets.Add((entry, resolvedValue));
        }

        var secretNamesLabel = requestedSecrets.Length == 0 ? null : string.Join(",", requestedSecrets);
        var redactor = BuildRedactor(resolvedSecrets.Select(static s => s.Value));
        var timeoutSeconds = Math.Clamp(
            request.TimeoutSeconds ?? IpcProtocol.DefaultExecTimeoutSeconds,
            1,
            IpcProtocol.MaxExecTimeoutSeconds);

        var psi = new ProcessStartInfo
        {
            FileName = request.Command,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory))
        {
            psi.WorkingDirectory = request.WorkingDirectory;
        }

        // Strict ArgumentList only — ZERO shell string interpolation.
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        // Strip broker credentials from inherited environment.
        foreach (var sensitiveEnv in StrippedChildEnvVars)
        {
            psi.Environment.Remove(sensitiveEnv);
        }

        // Inject allowed secrets strictly as environment variables (never argv).
        foreach (var (entry, resolvedVal) in resolvedSecrets)
        {
            var envVar = !string.IsNullOrWhiteSpace(entry.EnvVarName)
                ? entry.EnvVarName
                : VaultExporter.ToEnvVarName(entry.Name);
            psi.Environment[envVar] = resolvedVal;
        }

        try
        {
            using var process = new Process { StartInfo = psi };
            if (!process.Start())
            {
                sw.Stop();
                _audit.Append(profile!.Name, "exec", AuditDecision.Error, secretNamesLabel, durationMs: sw.ElapsedMilliseconds, note: "Failed to start subprocess.");
                return BrokerResult<BrokerExecResponse>.Fail("exec_error", "Failed to start subprocess.", AuditDecision.Error);
            }

            process.StandardInput.Close();

            var stdoutTask = ReadStreamBoundedAsync(process.StandardOutput.BaseStream, IpcProtocol.MaxExecOutputBytes, drainOnTruncate: true, CancellationToken.None);
            var stderrTask = ReadStreamBoundedAsync(process.StandardError.BaseStream, IpcProtocol.MaxExecOutputBytes, drainOnTruncate: true, CancellationToken.None);

            var timedOut = false;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

            try
            {
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                timedOut = true;
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Process may have exited concurrently.
                }

                try
                {
                    await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort wait after kill.
                }
            }

            var (rawStdout, stdoutTruncated) = await stdoutTask.ConfigureAwait(false);
            var (rawStderr, stderrTruncated) = await stderrTask.ConfigureAwait(false);

            var stdoutRedaction = redactor.Redact(rawStdout);
            var stderrRedaction = redactor.Redact(rawStderr);
            var totalRedactions = stdoutRedaction.RedactionsCount + stderrRedaction.RedactionsCount;
            var exitCode = timedOut ? -1 : process.ExitCode;

            sw.Stop();
            _audit.Append(
                agentProfile: profile!.Name,
                action: "exec",
                decision: AuditDecision.Allow,
                secretName: secretNamesLabel,
                redactionsCount: totalRedactions,
                durationMs: sw.ElapsedMilliseconds,
                note: $"cmd={Path.GetFileName(request.Command)} exit={exitCode}{(timedOut ? " timedOut=true" : "")}");

            return BrokerResult<BrokerExecResponse>.Success(new BrokerExecResponse(
                ExitCode: exitCode,
                Stdout: stdoutRedaction.RedactedText,
                Stderr: stderrRedaction.RedactedText,
                Redactions: totalRedactions,
                DurationMs: sw.ElapsedMilliseconds,
                TimedOut: timedOut,
                Truncated: stdoutTruncated || stderrTruncated));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            sw.Stop();
            var safeMsg = redactor.Redact(ex.Message);
            _audit.Append(
                profile!.Name,
                "exec",
                AuditDecision.Error,
                secretName: secretNamesLabel,
                redactionsCount: safeMsg.RedactionsCount,
                durationMs: sw.ElapsedMilliseconds,
                note: safeMsg.RedactedText);
            return BrokerResult<BrokerExecResponse>.Fail("exec_error", safeMsg.RedactedText, AuditDecision.Error);
        }
    }

    /// <summary>
    /// Issues a short-lived secret lease exclusively to the trusted <c>hasp</c> client binary
    /// (<c>hasp run</c> / <c>hasp_local_exec</c>) so it can blindly inject env vars and ephemeral
    /// 0600 RAM files into a local subprocess on a remote host without ever exposing secret values
    /// to an LLM. Enforces <c>profile.AllowLocalExec</c>, per-secret <c>secret.AllowLocalExec</c>,
    /// scope isolation, command allowlist / shell blocking, and optional human approval.
    /// </summary>
    public async Task<BrokerResult<BrokerLocalExecLeaseResponse>> LocalExecLeaseAsync(
        string? token,
        BrokerLocalExecLeaseRequest request,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        if (!TryAuthenticateAndRateLimit(token, "local_exec", out var profile, out var authError))
        {
            return BrokerResult<BrokerLocalExecLeaseResponse>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        var actionDecision = _policy.AuthorizeAction(profile!, "local_exec");
        if (actionDecision != AuditDecision.Allow)
        {
            _audit.Append(profile!.Name, "local_exec", actionDecision, durationMs: sw.ElapsedMilliseconds, note: "Profile does not allow local exec.");
            return BrokerResult<BrokerLocalExecLeaseResponse>.Fail(
                "policy_denied",
                "Profile is not permitted to run blind local commands (allowLocalExec=false).",
                actionDecision);
        }

        if (request is null || string.IsNullOrWhiteSpace(request.Command) || request.Command.Contains('\0'))
        {
            _audit.Append(profile!.Name, "local_exec", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Invalid or missing command.");
            return BrokerResult<BrokerLocalExecLeaseResponse>.Fail("invalid_request", "A valid command executable is required.", AuditDecision.Error);
        }

        var cmdBase = Path.GetFileName(request.Command.Trim());
        if (!_policy.IsLocalExecCommandAllowed(profile!, request.Command))
        {
            _audit.Append(
                profile!.Name,
                "local_exec",
                AuditDecision.DenyPolicy,
                targetHost: cmdBase,
                durationMs: sw.ElapsedMilliseconds,
                note: $"Command '{cmdBase}' denied for local_exec (blocked shell/env dumper or not in allowedExecCommands).");
            return BrokerResult<BrokerLocalExecLeaseResponse>.Fail(
                "policy_denied",
                $"Command '{cmdBase}' is not permitted for blind local execution under profile '{profile.Name}'.",
                AuditDecision.DenyPolicy);
        }

        var envNames = (request.Secrets ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var fileNames = (request.FileSecrets ?? [])
            .Where(static s => !string.IsNullOrWhiteSpace(s))
            .Select(static s => s.Trim())
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var allNames = envNames.Concat(fileNames).Distinct(StringComparer.Ordinal).ToArray();
        var resolvedByName = new Dictionary<string, (SecretEntry Entry, string Value)>(StringComparer.Ordinal);

        foreach (var secretName in allNames)
        {
            var entry = _vault.GetSecret(secretName);
            if (entry is null)
            {
                _audit.Append(profile!.Name, "local_exec", AuditDecision.DenyScope, secretName: secretName, targetHost: cmdBase, durationMs: sw.ElapsedMilliseconds, note: "Secret not found or outside profile scopes.");
                return BrokerResult<BrokerLocalExecLeaseResponse>.Fail("scope_denied", $"Secret '{secretName}' is not accessible to profile '{profile.Name}'.", AuditDecision.DenyScope);
            }

            var secretDecision = _policy.AuthorizeSecretAccess(profile!, entry.ToMetadata(), "local_exec");
            if (secretDecision != AuditDecision.Allow)
            {
                _audit.Append(profile!.Name, "local_exec", secretDecision, secretName: secretName, targetHost: cmdBase, durationMs: sw.ElapsedMilliseconds, note: "Secret denied for local_exec (allowLocalExec=false or out of scope).");
                return BrokerResult<BrokerLocalExecLeaseResponse>.Fail(
                    secretDecision == AuditDecision.DenyScope ? "scope_denied" : "policy_denied",
                    secretDecision == AuditDecision.DenyScope
                        ? $"Secret '{secretName}' is outside scopes for profile '{profile.Name}'."
                        : $"Secret '{secretName}' does not allow blind local execution (allowLocalExec=false).",
                    secretDecision);
            }

            if (entry.RequireApproval)
            {
                if (_approvals is null)
                {
                    _audit.Append(profile!.Name, "local_exec", AuditDecision.DenyApproval, secretName: secretName, targetHost: cmdBase, durationMs: sw.ElapsedMilliseconds, note: "Secret requires human approval for local_exec.");
                    return BrokerResult<BrokerLocalExecLeaseResponse>.Fail("approval_unavailable", $"Secret '{secretName}' requires human approval.", AuditDecision.DenyApproval);
                }

                var approvalTimeout = TimeSpan.FromSeconds(_policy.GetApprovalTimeoutSeconds());
                var reason = string.IsNullOrWhiteSpace(request.Reason)
                    ? $"local_exec {cmdBase}"
                    : $"{cmdBase}: {request.Reason.Trim()}";
                var (approved, aprRecord) = await _approvals.RequestApprovalAsync(
                    agentProfile: profile!.Name,
                    action: "local_exec",
                    secretName: secretName,
                    targetHost: cmdBase,
                    httpMethod: null,
                    targetPath: null,
                    reason: reason,
                    isRawRead: false,
                    timeout: approvalTimeout,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (!approved)
                {
                    _audit.Append(profile.Name, "local_exec", AuditDecision.DenyApproval, secretName: secretName, targetHost: cmdBase, durationMs: sw.ElapsedMilliseconds, note: $"Human approval {aprRecord.Status} (id={aprRecord.Id}).");
                    return BrokerResult<BrokerLocalExecLeaseResponse>.Fail("approval_denied", $"Human approval {aprRecord.Status.ToString().ToLowerInvariant()} for secret '{secretName}'.", AuditDecision.DenyApproval);
                }
            }

            string resolvedValue;
            try
            {
                resolvedValue = await _secretResolver.ResolveAsync(entry, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _audit.Append(profile!.Name, "local_exec", AuditDecision.Error, secretName: secretName, targetHost: cmdBase, durationMs: sw.ElapsedMilliseconds, note: $"Backend resolution failed ({entry.Backend}): {ex.Message}");
                return BrokerResult<BrokerLocalExecLeaseResponse>.Fail("backend_error", $"Failed to resolve secret '{secretName}' from {entry.Backend}: {ex.Message}", AuditDecision.Error);
            }

            resolvedByName[secretName] = (entry, resolvedValue);
        }

        var envItems = new List<LeasedSecretItem>(envNames.Length);
        foreach (var name in envNames)
        {
            var (entry, val) = resolvedByName[name];
            var envVar = !string.IsNullOrWhiteSpace(entry.EnvVarName)
                ? entry.EnvVarName
                : VaultExporter.ToEnvVarName(entry.Name);
            envItems.Add(new LeasedSecretItem(entry.Name, envVar, val));
        }

        var fileItems = new List<LeasedSecretItem>(fileNames.Length);
        foreach (var name in fileNames)
        {
            var (entry, val) = resolvedByName[name];
            var baseEnvVar = !string.IsNullOrWhiteSpace(entry.EnvVarName)
                ? entry.EnvVarName
                : VaultExporter.ToEnvVarName(entry.Name);
            var fileEnvVar = baseEnvVar.EndsWith("_FILE", StringComparison.Ordinal)
                ? baseEnvVar
                : baseEnvVar + "_FILE";
            fileItems.Add(new LeasedSecretItem(entry.Name, fileEnvVar, val));
        }

        var secretNamesLabel = allNames.Length == 0 ? null : string.Join(",", allNames);
        sw.Stop();
        _audit.Append(
            agentProfile: profile!.Name,
            action: "local_exec",
            decision: AuditDecision.Allow,
            secretName: secretNamesLabel,
            targetHost: cmdBase,
            durationMs: sw.ElapsedMilliseconds,
            note: $"cmd={cmdBase} env={envItems.Count} files={fileItems.Count}");

        return BrokerResult<BrokerLocalExecLeaseResponse>.Success(new BrokerLocalExecLeaseResponse(
            EnvSecrets: [.. envItems],
            FileSecrets: [.. fileItems],
            AllowedExecCommands: profile.AllowedExecCommands));
    }

    public BrokerResult<BrokerGetResponse> Get(string? token, BrokerGetRequest request) =>
        GetAsync(token, request, CancellationToken.None).GetAwaiter().GetResult();

    public async Task<BrokerResult<BrokerGetResponse>> GetAsync(
        string? token,
        BrokerGetRequest request,
        CancellationToken cancellationToken = default)
    {
        var sw = Stopwatch.StartNew();
        if (!TryAuthenticateAndRateLimit(token, "get", out var profile, out var authError))
        {
            return BrokerResult<BrokerGetResponse>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        if (request is null || string.IsNullOrWhiteSpace(request.Name))
        {
            _audit.Append(profile!.Name, "get", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Missing secret name.");
            return BrokerResult<BrokerGetResponse>.Fail("invalid_request", "Secret name is required.", AuditDecision.Error);
        }

        var entry = _vault.GetSecret(request.Name);
        if (entry is null)
        {
            var missingDecision = profile!.AllowRawRead ? AuditDecision.DenyScope : AuditDecision.DenyPolicy;
            _audit.Append(
                profile.Name,
                "get",
                missingDecision,
                secretName: request.Name,
                durationMs: sw.ElapsedMilliseconds,
                note: "Secret not found or raw read not permitted.");
            return BrokerResult<BrokerGetResponse>.Fail(
                missingDecision == AuditDecision.DenyScope ? "scope_denied" : "policy_denied",
                "Raw secret read denied.",
                missingDecision);
        }

        // Scope isolation always precedes raw-read and approval checks.
        if (!_policy.HasScopeAccess(profile!, entry.ToMetadata()))
        {
            _audit.Append(
                profile!.Name,
                "get",
                AuditDecision.DenyScope,
                secretName: entry.Name,
                durationMs: sw.ElapsedMilliseconds,
                note: "Secret is outside profile scopes.");
            return BrokerResult<BrokerGetResponse>.Fail(
                "scope_denied",
                $"Secret '{entry.Name}' is outside scopes for profile '{profile.Name}'.",
                AuditDecision.DenyScope);
        }

        var directAllowed = profile!.AllowRawRead && entry.AllowRawRead;
        var approvedByHuman = false;
        string? approvalId = null;

        if (!directAllowed)
        {
            if (entry.AllowApprovalRawRead && _approvals is not null)
            {
                var approvalTimeout = TimeSpan.FromSeconds(_policy.GetApprovalTimeoutSeconds());
                var (approved, aprRecord) = await _approvals.RequestApprovalAsync(
                    agentProfile: profile.Name,
                    action: "get",
                    secretName: entry.Name,
                    targetHost: null,
                    httpMethod: null,
                    targetPath: null,
                    reason: request.Reason,
                    isRawRead: true,
                    timeout: approvalTimeout,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (!approved)
                {
                    _audit.Append(
                        profile.Name,
                        "get",
                        AuditDecision.DenyApproval,
                        secretName: entry.Name,
                        durationMs: sw.ElapsedMilliseconds,
                        note: $"One-time raw secret read {aprRecord.Status} (id={aprRecord.Id}, by={aprRecord.DecidedBy ?? "none"}).");
                    return BrokerResult<BrokerGetResponse>.Fail(
                        "approval_denied",
                        $"Human approval {aprRecord.Status.ToString().ToLowerInvariant()} for raw read of '{entry.Name}'.",
                        AuditDecision.DenyApproval);
                }

                approvedByHuman = true;
                approvalId = aprRecord.Id;
            }
            else
            {
                _audit.Append(
                    profile.Name,
                    "get",
                    AuditDecision.DenyPolicy,
                    secretName: entry.Name,
                    durationMs: sw.ElapsedMilliseconds,
                    note: "Raw secret read requires both profile.allowRawRead and secret.allowRawRead (or secret.allowApprovalRawRead with approval coordinator).");
                return BrokerResult<BrokerGetResponse>.Fail(
                    "policy_denied",
                    $"Raw read denied for secret '{entry.Name}' (requires both profile and secret allowRawRead=true, or human approval enabled).",
                    AuditDecision.DenyPolicy);
            }
        }

        string resolvedValue;
        try
        {
            resolvedValue = await _secretResolver.ResolveAsync(entry, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _audit.Append(
                profile.Name,
                "get",
                AuditDecision.Error,
                secretName: entry.Name,
                durationMs: sw.ElapsedMilliseconds,
                note: $"Backend resolution failed ({entry.Backend}): {ex.Message}");
            return BrokerResult<BrokerGetResponse>.Fail(
                "backend_error",
                $"Failed to resolve secret '{entry.Name}' from {entry.Backend}: {ex.Message}",
                AuditDecision.Error);
        }

        _audit.Append(
            profile.Name,
            "get",
            AuditDecision.Allow,
            secretName: entry.Name,
            durationMs: sw.ElapsedMilliseconds,
            note: approvedByHuman
                ? $"Approved one-time break-glass raw secret read (id={approvalId})."
                : "Explicit opt-in raw secret read.");

        return BrokerResult<BrokerGetResponse>.Success(new BrokerGetResponse(entry.Name, resolvedValue));
    }

    public BrokerResult<BrokerRequestSecretResponse> RequestSecret(
        string? token,
        BrokerRequestSecretRequest request)
    {
        var sw = Stopwatch.StartNew();
        if (!TryAuthenticateAndRateLimit(token, "request_secret", out var profile, out var authError))
        {
            return BrokerResult<BrokerRequestSecretResponse>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        if (_secretRequests is null)
        {
            _audit.Append(profile!.Name, "request_secret", AuditDecision.Error, durationMs: sw.ElapsedMilliseconds, note: "Secret request coordinator unavailable.");
            return BrokerResult<BrokerRequestSecretResponse>.Fail("unavailable", "hasp_request_secret requires haspd with Web UI enabled.", AuditDecision.Error);
        }

        if (request is null || string.IsNullOrWhiteSpace(request.Name))
        {
            return BrokerResult<BrokerRequestSecretResponse>.Fail("invalid_request", "Secret name is required.", AuditDecision.Error);
        }

        string validName;
        try
        {
            validName = NameValidation.ValidateSecretName(request.Name.Trim());
        }
        catch (ArgumentException ex)
        {
            return BrokerResult<BrokerRequestSecretResponse>.Fail("invalid_request", ex.Message, AuditDecision.Error);
        }

        if (!request.ReplaceExisting && _vault.GetMetadata(validName) is not null)
        {
            _audit.Append(profile!.Name, "request_secret", AuditDecision.DenyPolicy, secretName: validName, durationMs: sw.ElapsedMilliseconds, note: "Secret already exists and replaceExisting=false.");
            return BrokerResult<BrokerRequestSecretResponse>.Fail(
                "already_exists",
                $"Secret '{validName}' already exists in Hasp. Use it by handle or pass replaceExisting=true to request a rotation.",
                AuditDecision.DenyPolicy);
        }

        var profileScopeSet = new HashSet<string>(profile!.Scopes, StringComparer.OrdinalIgnoreCase);
        var requestedScopes = (request.Scopes ?? [])
            .Where(s => !string.IsNullOrWhiteSpace(s) && profileScopeSet.Contains(s.Trim()))
            .ToArray();
        if (requestedScopes.Length == 0)
        {
            requestedScopes = [profile.Scopes[0]];
        }

        SecretRequestSession session;
        try
        {
            session = _secretRequests.CreateRequest(
                agentProfile: profile.Name,
                secretName: validName,
                reason: request.Reason,
                description: request.Description,
                scopes: requestedScopes,
                allowedHosts: request.AllowedHosts,
                allowedMethods: request.AllowedMethods,
                allowedPaths: request.AllowedPaths,
                envVarName: request.EnvVarName,
                replaceExisting: request.ReplaceExisting);
        }
        catch (ArgumentException ex)
        {
            return BrokerResult<BrokerRequestSecretResponse>.Fail("invalid_request", ex.Message, AuditDecision.Error);
        }

        var baseUrl = (_policy.GetPublicBaseUrl() ?? _baseUrlProvider?.Invoke() ?? "http://127.0.0.1:8443").TrimEnd('/');
        var requestUrl = $"{baseUrl}/request/{session.Token}";

        _audit.Append(
            profile.Name,
            "request_secret",
            AuditDecision.Allow,
            secretName: session.SecretName,
            durationMs: sw.ElapsedMilliseconds,
            note: $"Created one-time secret request (expires={session.ExpiresAt:O})");

        return BrokerResult<BrokerRequestSecretResponse>.Success(new BrokerRequestSecretResponse(
            Token: session.Token,
            SecretName: session.SecretName,
            Status: session.Status,
            RequestUrl: requestUrl,
            ExpiresAt: session.ExpiresAt,
            Instructions: $"Ask the human operator to open {requestUrl} in their browser and store '{session.SecretName}' directly in Hasp (Local vault.enc or Bitwarden). Never ask the user to paste the secret into chat."));
    }

    public BrokerResult<AgenticAuditSummary> AuditSummary(
        string? token,
        BrokerAuditSummaryRequest? request = null,
        bool isAdmin = false)
    {
        var sw = Stopwatch.StartNew();
        if (isAdmin)
        {
            var adminSummary = _audit.BuildAgenticSummary(request?.AgentProfile, request?.From, request?.To);
            return BrokerResult<AgenticAuditSummary>.Success(adminSummary);
        }

        if (!TryAuthenticateAndRateLimit(token, "audit_summary", out var profile, out var authError))
        {
            return BrokerResult<AgenticAuditSummary>.Fail(authError!.Code, authError.Message, authError.Decision);
        }

        var actionDecision = _policy.AuthorizeAction(profile!, "audit_summary");
        if (actionDecision != AuditDecision.Allow)
        {
            _audit.Append(profile!.Name, "audit_summary", actionDecision, durationMs: sw.ElapsedMilliseconds, note: "Audit summary denied.");
            return BrokerResult<AgenticAuditSummary>.Fail("policy_denied", "Action 'audit_summary' denied.", actionDecision);
        }

        // Agents are strictly scoped to their own profile's audit summary (never other profiles).
        var summary = _audit.BuildAgenticSummary(profile!.Name, request?.From, request?.To);
        _audit.Append(profile.Name, "audit_summary", AuditDecision.Allow, durationMs: sw.ElapsedMilliseconds);
        return BrokerResult<AgenticAuditSummary>.Success(summary);
    }

    private bool TryAuthenticateAndRateLimit(
        string? token,
        string action,
        out AgentProfile? profile,
        out IpcError? error)
    {
        profile = _policy.AuthenticateToken(token);
        if (profile is null)
        {
            _audit.Append(
                agentProfile: "anonymous",
                action: action,
                decision: AuditDecision.DenyPolicy,
                note: "Missing, invalid, or revoked agent token.");
            error = new IpcError("unauthorized", "Missing, invalid, or revoked agent token.", AuditDecision.DenyPolicy);
            return false;
        }

        if (!_policy.TryConsumeRateLimit(profile))
        {
            _audit.Append(
                agentProfile: profile.Name,
                action: action,
                decision: AuditDecision.DenyRateLimit,
                note: $"Exceeded maxRequestsPerMinute={profile.MaxRequestsPerMinute}.");
            error = new IpcError("rate_limited", $"Rate limit exceeded for profile '{profile.Name}'.", AuditDecision.DenyRateLimit);
            return false;
        }

        error = null;
        return true;
    }

    private async Task<HostValidationResult> ValidateNonSecretUrlAsync(string targetUrl, CancellationToken ct)
    {
        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out var uri))
        {
            return new HostValidationResult(false, null, null, [], "Target URL is not a valid absolute URI.");
        }

        // Allow only the URI's own host as pattern, but forbid literal internal IPs because no secret allowlisted them.
        var hostPattern = uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}";
        if (IPAddress.TryParse(uri.Host.Trim('[', ']'), out var literalIp) && HostPolicy.IsBlockedInternalAddress(literalIp))
        {
            return new HostValidationResult(false, null, null, [], $"Blocked internal/loopback IP '{literalIp}'.");
        }

        return await HostPolicy.ValidateAsync(targetUrl, [hostPattern], _dnsResolver, ct).ConfigureAwait(false);
    }

    private static bool HasMalformedPlaceholder(string? text)
    {
        if (string.IsNullOrEmpty(text) || !text.Contains("{{secret:", StringComparison.Ordinal))
        {
            return false;
        }

        var allMatches = AnySecretPlaceholderRegex().Matches(text);
        if (allMatches.Count == 0)
        {
            // Contains "{{secret:" without a closing "}}".
            return true;
        }

        foreach (Match m in allMatches)
        {
            if (!SecretPlaceholderRegex().IsMatch(m.Value))
            {
                return true;
            }
        }

        // Ensure no stray unclosed "{{secret:" remains after removing valid placeholders.
        var stripped = SecretPlaceholderRegex().Replace(text, string.Empty);
        return stripped.Contains("{{secret:", StringComparison.Ordinal);
    }

    private static bool HasPlaceholderInUrlAuthority(string rawUrl)
    {
        var trimmed = rawUrl.Trim();
        var schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return trimmed.Contains("{{secret:", StringComparison.Ordinal);
        }

        var beforeAuthority = trimmed[..schemeEnd];
        if (beforeAuthority.Contains("{{secret:", StringComparison.Ordinal))
        {
            return true;
        }

        var authorityStart = schemeEnd + 3;
        var authorityEnd = trimmed.IndexOfAny(['/', '?', '#'], authorityStart);
        var authority = authorityEnd < 0
            ? trimmed[authorityStart..]
            : trimmed[authorityStart..authorityEnd];

        return authority.Contains("{{secret:", StringComparison.Ordinal);
    }

    private static List<string> ExtractPlaceholderNames(BrokerHttpRequest request)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        var ordered = new List<string>();

        void Scan(string? input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return;
            }

            foreach (Match m in SecretPlaceholderRegex().Matches(input))
            {
                var name = m.Groups[1].Value;
                if (set.Add(name))
                {
                    ordered.Add(name);
                }
            }
        }

        Scan(request.Url);
        Scan(request.Body);
        if (request.Headers is not null)
        {
            foreach (var (k, v) in request.Headers)
            {
                Scan(k);
                Scan(v);
            }
        }

        return ordered;
    }

    private SecretRedactor BuildRedactor(IEnumerable<string> activeResolvedValues)
    {
        var all = new List<string>(_vault.GetAllSecretValues());
        all.AddRange(_secretResolver.GetCachedValuesForRedaction());
        all.AddRange(activeResolvedValues);
        return new SecretRedactor(all);
    }

    private static string SubstitutePlaceholders(string input, Dictionary<string, string> secrets)
    {
        if (string.IsNullOrEmpty(input) || secrets.Count == 0 || !input.Contains("{{secret:", StringComparison.Ordinal))
        {
            return input;
        }

        return SecretPlaceholderRegex().Replace(input, match =>
        {
            var name = match.Groups[1].Value;
            return secrets.TryGetValue(name, out var value) ? value : match.Value;
        });
    }

    private static string? TryExtractPath(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return null;
        }

        return uri.AbsolutePath;
    }

    private static string? TryExtractHostPort(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            return null;
        }

        return uri.IsDefaultPort ? uri.Host.ToLowerInvariant() : $"{uri.Host.ToLowerInvariant()}:{uri.Port}";
    }

    private static async Task<(string Text, bool Truncated)> ReadStreamBoundedAsync(
        Stream stream,
        int maxBytes,
        bool drainOnTruncate,
        CancellationToken ct)
    {
        using var ms = new MemoryStream(capacity: Math.Min(maxBytes, 8192));
        var buffer = new byte[8192];
        var truncated = false;

        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (!truncated)
            {
                var remaining = maxBytes - (int)ms.Length;
                if (remaining > 0)
                {
                    var toWrite = Math.Min(remaining, read);
                    ms.Write(buffer, 0, toWrite);
                    if (read > toWrite)
                    {
                        truncated = true;
                        if (!drainOnTruncate)
                        {
                            break;
                        }
                    }
                }
                else
                {
                    truncated = true;
                    if (!drainOnTruncate)
                    {
                        break;
                    }
                }
            }
            else if (!drainOnTruncate)
            {
                break;
            }
        }

        var text = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        return (text, truncated);
    }
}
