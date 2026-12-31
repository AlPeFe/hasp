using System.Net;
using System.Net.Sockets;

namespace Hasp.Core;

/// <summary>
/// Strict <c>allowed_hosts</c> and SSRF defense for <c>hasp_http</c>.
/// Enforces http/https only, blocks embedded URL credentials, validates exact and wildcard host rules,
/// resolves DNS and blocks loopback / link-local / cloud-metadata IPs unless explicitly allowlisted
/// as literal IPs, and constructs HTTP handlers with redirects strictly disabled.
/// </summary>
public static class HostPolicy
{
    public static async Task<HostValidationResult> ValidateAsync(
        string targetUrl,
        IReadOnlyCollection<string> allowedHosts,
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsResolver = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(targetUrl))
        {
            return Deny("Target URL must not be empty.");
        }

        if (allowedHosts is null || allowedHosts.Count == 0)
        {
            return Deny("Secret has no allowed_hosts configured (default deny).");
        }

        if (!Uri.TryCreate(targetUrl.Trim(), UriKind.Absolute, out var uri))
        {
            return Deny("Target URL is not a valid absolute URI.");
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return Deny($"Unsupported URL scheme '{uri.Scheme}'. Only http and https are allowed.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo) || HasEmbeddedAuthorityCredentials(targetUrl))
        {
            return Deny("Embedded credentials in URL authority are strictly forbidden.");
        }

        if (string.IsNullOrWhiteSpace(uri.Host))
        {
            return Deny("Target URL has an empty host.");
        }

        var targetHost = NormalizeHost(uri.Host);
        var targetPort = uri.Port;

        var matchedAny = false;
        var explicitlyAllowlistedIps = new HashSet<IPAddress>();

        foreach (var rawPattern in allowedHosts)
        {
            if (!TryParseHostPattern(rawPattern, out var pattern))
            {
                continue;
            }

            if (!MatchesPattern(targetHost, targetPort, pattern))
            {
                continue;
            }

            matchedAny = true;
            if (pattern.LiteralIp is not null)
            {
                explicitlyAllowlistedIps.Add(NormalizeIp(pattern.LiteralIp));
            }
        }

        if (!matchedAny)
        {
            return Deny($"Host '{targetHost}:{targetPort}' is not permitted by secret allowed_hosts.");
        }

        IPAddress[] resolvedIps;
        if (IPAddress.TryParse(targetHost, out var literalTargetIp))
        {
            resolvedIps = [NormalizeIp(literalTargetIp)];
        }
        else
        {
            try
            {
                var resolver = dnsResolver ?? DefaultDnsResolveAsync;
                var rawIps = await resolver(targetHost, cancellationToken).ConfigureAwait(false);
                if (rawIps is null || rawIps.Length == 0)
                {
                    return Deny($"DNS resolution returned no addresses for '{targetHost}'.");
                }

                resolvedIps = rawIps.Select(NormalizeIp).Distinct().ToArray();
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                return Deny($"DNS resolution failed for '{targetHost}': {ex.Message}");
            }
        }

        foreach (var ip in resolvedIps)
        {
            if (IsBlockedInternalAddress(ip) && !explicitlyAllowlistedIps.Contains(ip))
            {
                return Deny(
                    $"Resolved IP '{ip}' for host '{targetHost}' is a blocked loopback, link-local, or cloud metadata address and is not explicitly allowlisted as a literal IP.");
            }
        }

        return new HostValidationResult(
            IsAllowed: true,
            NormalizedHost: targetHost,
            Port: targetPort,
            ResolvedIps: resolvedIps.Select(static ip => ip.ToString()).ToArray(),
            DenyReason: null);
    }

    /// <summary>
    /// Validates a host pattern for use in <c>allowed_hosts</c> (e.g. <c>api.example.com</c>,
    /// <c>api.example.com:8443</c>, <c>*.example.com</c>, or literal IP <c>198.51.100.10:8080</c>).
    /// </summary>
    public static bool IsValidHostPattern(string pattern) => TryParseHostPattern(pattern, out _);

    /// <summary>
    /// Validates a path glob pattern for use in <c>allowed_paths</c> (must start with '/',
    /// supports '*' single-segment and '**' multi-segment globs, rejects traversal and encoded slashes).
    /// </summary>
    public static bool IsValidPathPattern(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern))
        {
            return false;
        }

        var trimmed = pattern.Trim();
        if (!trimmed.StartsWith('/'))
        {
            return false;
        }

        if (trimmed.Contains('?') || trimmed.Contains('#') || trimmed.Contains('\\') || trimmed.Contains('\0'))
        {
            return false;
        }

        if (HasForbiddenEncodedPathTokens(trimmed))
        {
            return false;
        }

        var segments = trimmed.Split('/');
        foreach (var seg in segments)
        {
            if (seg is "." or "..")
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Enforces per-secret HTTP method and URL path glob allowlists.
    /// Rejects dot-segments ('.', '..'), backslashes, and encoded traversal/slash tokens
    /// (%2F, %5C, %2E, %25) to prevent path-parser differential bypasses.
    /// </summary>
    public static (bool IsAllowed, string? DenyReason) ValidateMethodAndPath(
        string targetUrl,
        string httpMethod,
        IReadOnlyCollection<string>? allowedMethods,
        IReadOnlyCollection<string>? allowedPaths)
    {
        var methodUpper = (httpMethod ?? string.Empty).Trim().ToUpperInvariant();
        if (allowedMethods is { Count: > 0 } &&
            !allowedMethods.Any(m => string.Equals(m.Trim(), methodUpper, StringComparison.OrdinalIgnoreCase)))
        {
            return (false, $"HTTP method '{methodUpper}' is not permitted by secret allowed_methods ([{string.Join(", ", allowedMethods)}]).");
        }

        var rawPath = ExtractRawPath(targetUrl);
        if (rawPath is null)
        {
            return (false, "Could not parse URL path for path policy validation.");
        }

        // Always reject dot-segments and backslashes on any secret-bearing request.
        if (rawPath.Contains('\\') || HasDotSegments(rawPath) || HasForbiddenDotOrBackslashEncoding(rawPath))
        {
            return (false, $"URL path '{rawPath}' contains forbidden traversal segments or backslash encodings.");
        }

        if (allowedPaths is null || allowedPaths.Count == 0)
        {
            return (true, null);
        }

        // When path rules are active, strictly refuse %2F, %5C, %2E, and %25 to avoid proxy/upstream decoding mismatch.
        if (HasForbiddenEncodedPathTokens(rawPath))
        {
            return (false, $"URL path '{rawPath}' contains forbidden percent-encoded slash or percent tokens (%2F, %5C, %2E, %25) while allowed_paths is enforced.");
        }

        foreach (var pattern in allowedPaths)
        {
            if (string.IsNullOrWhiteSpace(pattern))
            {
                continue;
            }

            if (MatchesPathGlob(rawPath, pattern.Trim()))
            {
                return (true, null);
            }
        }

        return (false, $"URL path '{rawPath}' is not permitted by secret allowed_paths.");
    }

    private static string? ExtractRawPath(string targetUrl)
    {
        if (string.IsNullOrWhiteSpace(targetUrl))
        {
            return null;
        }

        var trimmed = targetUrl.Trim();
        var schemeEnd = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return null;
        }

        var afterAuthority = trimmed.IndexOfAny(['/', '?', '#'], schemeEnd + 3);
        if (afterAuthority < 0 || trimmed[afterAuthority] != '/')
        {
            return "/";
        }

        var endOfPath = trimmed.IndexOfAny(['?', '#'], afterAuthority);
        return endOfPath < 0 ? trimmed[afterAuthority..] : trimmed[afterAuthority..endOfPath];
    }

    private static bool HasDotSegments(string path)
    {
        foreach (var seg in path.Split('/'))
        {
            if (seg is "." or "..")
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasForbiddenDotOrBackslashEncoding(string path) =>
        path.Contains("%2e", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("%5c", StringComparison.OrdinalIgnoreCase);

    private static bool HasForbiddenEncodedPathTokens(string path) =>
        path.Contains("%2f", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("%5c", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("%2e", StringComparison.OrdinalIgnoreCase) ||
        path.Contains("%25", StringComparison.OrdinalIgnoreCase);

    private static bool MatchesPathGlob(string path, string pattern)
    {
        var pathSegs = SplitPathSegments(path);
        var patSegs = SplitPathSegments(pattern);
        return MatchSegments(pathSegs, 0, patSegs, 0);
    }

    private static string[] SplitPathSegments(string path) =>
        path.TrimStart('/').Split('/', StringSplitOptions.None);

    private static bool MatchSegments(string[] path, int pi, string[] pat, int qi)
    {
        while (qi < pat.Length)
        {
            if (pat[qi] == "**")
            {
                // Collapse consecutive **
                while (qi + 1 < pat.Length && pat[qi + 1] == "**")
                {
                    qi++;
                }

                if (qi == pat.Length - 1)
                {
                    return true;
                }

                for (var skip = pi; skip <= path.Length; skip++)
                {
                    if (MatchSegments(path, skip, pat, qi + 1))
                    {
                        return true;
                    }
                }

                return false;
            }

            if (pi >= path.Length)
            {
                return false;
            }

            if (!MatchSingleSegment(path[pi], pat[qi]))
            {
                return false;
            }

            pi++;
            qi++;
        }

        return pi == path.Length;
    }

    private static bool MatchSingleSegment(string segment, string pattern)
    {
        var si = 0;
        var pi = 0;
        var starIdx = -1;
        var matchIdx = 0;

        while (si < segment.Length)
        {
            if (pi < pattern.Length && pattern[pi] == segment[si])
            {
                si++;
                pi++;
            }
            else if (pi < pattern.Length && pattern[pi] == '*')
            {
                starIdx = pi++;
                matchIdx = si;
            }
            else if (starIdx != -1)
            {
                pi = starIdx + 1;
                si = ++matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (pi < pattern.Length && pattern[pi] == '*')
        {
            pi++;
        }

        return pi == pattern.Length;
    }

    /// <summary>
    /// Returns true if the given bind host/address refers strictly to a loopback interface.
    /// </summary>
    public static bool IsLoopbackHost(string hostOrAddress)
    {
        if (string.IsNullOrWhiteSpace(hostOrAddress))
        {
            return false;
        }

        var trimmed = hostOrAddress.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            trimmed = trimmed[1..^1];
        }

        if (string.Equals(trimmed, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(trimmed, out var ip))
        {
            var normalized = NormalizeIp(ip);
            return IPAddress.IsLoopback(normalized);
        }

        return false;
    }

    /// <summary>
    /// Returns true for loopback (127.0.0.0/8, ::1), RFC 1918 private LAN (10.0.0.0/8, 172.16.0.0/12,
    /// 192.168.0.0/16), CGNAT (100.64.0.0/10), link-local / cloud metadata (169.254.0.0/16, fe80::/10),
    /// IPv6 ULA (fc00::/7), multicast/broadcast, and unspecified (0.0.0.0/8, ::) addresses.
    /// </summary>
    public static bool IsBlockedInternalAddress(IPAddress address)
    {
        var ip = NormalizeIp(address);

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var bytes = ip.GetAddressBytes();
            if (bytes[0] == 127)
            {
                return true; // 127.0.0.0/8 loopback
            }

            if (bytes[0] == 10)
            {
                return true; // 10.0.0.0/8 RFC 1918 private
            }

            if (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
            {
                return true; // 172.16.0.0/12 RFC 1918 private
            }

            if (bytes[0] == 192 && bytes[1] == 168)
            {
                return true; // 192.168.0.0/16 RFC 1918 private
            }

            if (bytes[0] == 100 && bytes[1] is >= 64 and <= 127)
            {
                return true; // 100.64.0.0/10 CGNAT / Tailscale
            }

            if (bytes[0] == 169 && bytes[1] == 254)
            {
                return true; // 169.254.0.0/16 link-local & cloud metadata (169.254.169.254)
            }

            if (bytes[0] == 0 || bytes[0] >= 224)
            {
                return true; // 0.0.0.0/8 unspecified, 224.0.0.0/4 multicast, 240.0.0.0/4 reserved/broadcast
            }

            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6Multicast)
            {
                return true;
            }

            var bytes = ip.GetAddressBytes();
            // fe80::/10 link-local
            if (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80)
            {
                return true;
            }

            // fc00::/7 Unique Local Address (ULA)
            if ((bytes[0] & 0xFE) == 0xFC)
            {
                return true;
            }

            return false;
        }

        return true;
    }

    /// <summary>
    /// Creates a <see cref="SocketsHttpHandler"/> with redirects, cookies, and system proxies disabled
    /// so injected secrets cannot leak cross-origin via 3xx responses.
    /// </summary>
    public static SocketsHttpHandler CreateNoRedirectHandler(TimeSpan? connectTimeout = null) => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(10),
        PooledConnectionLifetime = TimeSpan.FromMinutes(1)
    };

    /// <summary>
    /// Creates a <see cref="SocketsHttpHandler"/> pinned to the exact validated IP addresses from
    /// <see cref="ValidateAsync"/> with redirects strictly disabled, preventing DNS rebinding TOCTOU.
    /// </summary>
    public static SocketsHttpHandler CreatePinnedHttpHandler(
        HostValidationResult validatedResult,
        TimeSpan? connectTimeout = null)
    {
        ArgumentNullException.ThrowIfNull(validatedResult);
        if (!validatedResult.IsAllowed || validatedResult.ResolvedIps.Length == 0)
        {
            throw new InvalidOperationException("Cannot create pinned HTTP handler from a denied host validation result.");
        }

        var pinnedIps = validatedResult.ResolvedIps.Select(IPAddress.Parse).ToArray();
        var handler = CreateNoRedirectHandler(connectTimeout);
        handler.ConnectCallback = async (context, ct) =>
        {
            Exception? lastError = null;
            foreach (var ip in pinnedIps)
            {
                var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };

                try
                {
                    await socket.ConnectAsync(ip, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    socket.Dispose();
                    lastError = ex;
                }
            }

            throw lastError ?? new SocketException((int)SocketError.HostUnreachable);
        };

        return handler;
    }

    private static Task<IPAddress[]> DefaultDnsResolveAsync(string host, CancellationToken ct) =>
        Dns.GetHostAddressesAsync(host, ct);

    private static HostValidationResult Deny(string reason) => new(
        IsAllowed: false,
        NormalizedHost: null,
        Port: null,
        ResolvedIps: [],
        DenyReason: reason);

    private static bool HasEmbeddedAuthorityCredentials(string rawUrl)
    {
        var schemeEnd = rawUrl.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd < 0)
        {
            return false;
        }

        var authorityStart = schemeEnd + 3;
        var authorityEnd = rawUrl.IndexOfAny(['/', '?', '#'], authorityStart);
        var authority = authorityEnd < 0
            ? rawUrl[authorityStart..]
            : rawUrl[authorityStart..authorityEnd];

        return authority.Contains('@', StringComparison.Ordinal);
    }

    private static string NormalizeHost(string host)
    {
        var trimmed = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            trimmed = trimmed[1..^1];
        }

        return trimmed;
    }

    private static IPAddress NormalizeIp(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private static bool MatchesPattern(string targetHost, int targetPort, ParsedHostPattern pattern)
    {
        if (pattern.Port.HasValue && pattern.Port.Value != targetPort)
        {
            return false;
        }

        if (pattern.IsWildcard)
        {
            // *.example.com matches foo.example.com and a.b.example.com, NOT example.com or evil-example.com
            var suffix = "." + pattern.Host;
            return targetHost.Length > suffix.Length &&
                   targetHost.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);
        }

        if (pattern.LiteralIp is not null && IPAddress.TryParse(targetHost, out var targetIp))
        {
            return NormalizeIp(pattern.LiteralIp).Equals(NormalizeIp(targetIp));
        }

        return string.Equals(targetHost, pattern.Host, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryParseHostPattern(string rawPattern, out ParsedHostPattern parsed)
    {
        parsed = default;
        if (string.IsNullOrWhiteSpace(rawPattern))
        {
            return false;
        }

        var value = rawPattern.Trim().ToLowerInvariant();
        if (value.Contains("://", StringComparison.Ordinal) ||
            value.Contains('/', StringComparison.Ordinal) ||
            value.Contains('@', StringComparison.Ordinal) ||
            value.Contains('?', StringComparison.Ordinal) ||
            value.Contains('#', StringComparison.Ordinal))
        {
            return false;
        }

        string hostPart;
        int? port = null;

        if (value.StartsWith('['))
        {
            // Bracketed IPv6 literal: [::1] or [::1]:8443
            var closeBracket = value.IndexOf(']');
            if (closeBracket <= 1)
            {
                return false;
            }

            hostPart = value[1..closeBracket];
            var remainder = value[(closeBracket + 1)..];
            if (!string.IsNullOrEmpty(remainder))
            {
                if (!remainder.StartsWith(':') || !TryParsePort(remainder[1..], out var parsedPort))
                {
                    return false;
                }

                port = parsedPort;
            }

            if (!IPAddress.TryParse(hostPart, out var ipv6))
            {
                return false;
            }

            parsed = new ParsedHostPattern(NormalizeIp(ipv6).ToString(), port, IsWildcard: false, NormalizeIp(ipv6));
            return true;
        }

        // Unbracketed IPv6 literal (e.g. "::1") has >= 2 colons
        if (value.Count(static c => c == ':') >= 2)
        {
            if (!IPAddress.TryParse(value, out var ipv6))
            {
                return false;
            }

            parsed = new ParsedHostPattern(NormalizeIp(ipv6).ToString(), null, IsWildcard: false, NormalizeIp(ipv6));
            return true;
        }

        var colonIdx = value.LastIndexOf(':');
        if (colonIdx >= 0)
        {
            hostPart = value[..colonIdx];
            if (!TryParsePort(value[(colonIdx + 1)..], out var parsedPort))
            {
                return false;
            }

            port = parsedPort;
        }
        else
        {
            hostPart = value;
        }

        hostPart = hostPart.TrimEnd('.');
        if (string.IsNullOrWhiteSpace(hostPart))
        {
            return false;
        }

        if (hostPart.StartsWith("*.", StringComparison.Ordinal))
        {
            var baseDomain = hostPart[2..];
            // Reject overly broad wildcards like "*" or "*.com" (require at least 2 domain labels)
            if (string.IsNullOrWhiteSpace(baseDomain) ||
                baseDomain.Contains('*', StringComparison.Ordinal) ||
                baseDomain.Split('.', StringSplitOptions.RemoveEmptyEntries).Length < 2)
            {
                return false;
            }

            parsed = new ParsedHostPattern(baseDomain, port, IsWildcard: true, LiteralIp: null);
            return true;
        }

        if (hostPart.Contains('*', StringComparison.Ordinal))
        {
            return false;
        }

        if (IPAddress.TryParse(hostPart, out var ipv4))
        {
            var normIp = NormalizeIp(ipv4);
            parsed = new ParsedHostPattern(normIp.ToString(), port, IsWildcard: false, normIp);
            return true;
        }

        parsed = new ParsedHostPattern(hostPart, port, IsWildcard: false, LiteralIp: null);
        return true;
    }

    private static bool TryParsePort(string text, out int port) =>
        int.TryParse(text, out port) && port is >= 1 and <= 65535;

    private readonly record struct ParsedHostPattern(
        string Host,
        int? Port,
        bool IsWildcard,
        IPAddress? LiteralIp);
}
