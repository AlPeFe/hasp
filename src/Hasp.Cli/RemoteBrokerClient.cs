using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Hasp.Core;
using Hasp.Daemon;

namespace Hasp.Cli;

/// <summary>
/// Remote HTTPS broker client allowing <c>hasp mcp</c> on any host (laptop, VPS, remote runner)
/// to reach a home-hosted <c>haspd</c> (for example behind Cloudflare Tunnel + Cloudflare Access).
/// Refuses plaintext <c>http://</c> for non-loopback hosts.
/// </summary>
public sealed class RemoteBrokerClient : IDisposable
{
    private readonly Uri _rpcUri;
    private readonly string? _cfAccessClientId;
    private readonly string? _cfAccessClientSecret;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    public Uri BaseUri { get; }

    public RemoteBrokerClient(
        string baseUrl,
        string? cfAccessClientId = null,
        string? cfAccessClientSecret = null,
        HttpClient? httpClient = null)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            throw new ArgumentException("Remote broker URL must not be empty.", nameof(baseUrl));
        }

        if (!Uri.TryCreate(baseUrl.Trim().TrimEnd('/'), UriKind.Absolute, out var uri))
        {
            throw new ArgumentException($"Invalid remote broker URL '{baseUrl}'.", nameof(baseUrl));
        }

        if (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
        {
            if (!HostPolicy.IsLoopbackHost(uri.Host))
            {
                throw new InvalidOperationException(
                    $"Refusing plaintext http:// connection to non-loopback host '{uri.Host}'. Use https:// (e.g. via Cloudflare Tunnel).");
            }
        }
        else if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException($"Unsupported remote broker URL scheme '{uri.Scheme}'. Use https://.", nameof(baseUrl));
        }

        BaseUri = uri;
        _rpcUri = new Uri(uri.ToString().TrimEnd('/') + "/broker/rpc");
        _cfAccessClientId = string.IsNullOrWhiteSpace(cfAccessClientId) ? null : cfAccessClientId.Trim();
        _cfAccessClientSecret = string.IsNullOrWhiteSpace(cfAccessClientSecret) ? null : cfAccessClientSecret.Trim();
        _ownsHttp = httpClient is null;
        _http = httpClient ?? new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false
        })
        {
            Timeout = TimeSpan.FromMinutes(4)
        };
    }

    public async Task<IpcClientResponse> SendAsync(
        string method,
        object? parameters,
        string? token,
        string? requestId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(method);

        JsonElement? paramElement = parameters is null
            ? null
            : JsonSerializer.SerializeToElement(parameters, HaspJson.Compact);

        var bodyObj = new
        {
            id = requestId ?? Guid.NewGuid().ToString("N")[..12],
            method,
            @params = paramElement
        };

        using var req = new HttpRequestMessage(HttpMethod.Post, _rpcUri)
        {
            Content = new StringContent(JsonSerializer.Serialize(bodyObj, HaspJson.Compact), Encoding.UTF8, "application/json")
        };

        req.Headers.Add("X-Hasp-Request", "1");
        if (!string.IsNullOrWhiteSpace(token))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Trim());
        }

        if (!string.IsNullOrWhiteSpace(_cfAccessClientId) && !string.IsNullOrWhiteSpace(_cfAccessClientSecret))
        {
            req.Headers.Add("CF-Access-Client-Id", _cfAccessClientId);
            req.Headers.Add("CF-Access-Client-Secret", _cfAccessClientSecret);
        }

        using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var text = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if ((int)resp.StatusCode is >= 300 and <= 399)
        {
            throw new InvalidOperationException(
                $"Remote broker returned redirect HTTP {(int)resp.StatusCode} (check Cloudflare Access Service Token headers).");
        }

        IpcClientResponse? parsed = null;
        if (!string.IsNullOrWhiteSpace(text))
        {
            try
            {
                parsed = JsonSerializer.Deserialize<IpcClientResponse>(text, HaspJson.Compact);
            }
            catch (JsonException)
            {
                // Fall through to status-based error below.
            }
        }

        if (parsed is not null)
        {
            return parsed;
        }

        return new IpcClientResponse(
            Id: bodyObj.id,
            Ok: false,
            Result: null,
            Error: new IpcError(
                "remote_error",
                $"Remote broker returned HTTP {(int)resp.StatusCode}: {(text.Length > 200 ? text[..200] : text)}"));
    }

    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
