using System.Net;
using Hasp.Core;

namespace Hasp.Daemon;

public sealed record ValidatedListenAddress(string Host, int Port, string ListenUrl);

/// <summary>
/// Parses and enforces strict loopback-only bind policy for <c>--ui-listen</c>,
/// refusing non-loopback addresses unless <c>--unsafe-allow-non-loopback</c> is set.
/// </summary>
public static class ListenAddressValidator
{
    public static ValidatedListenAddress ParseAndValidate(string listenAddress, bool allowNonLoopback = false)
    {
        if (string.IsNullOrWhiteSpace(listenAddress))
        {
            throw new ArgumentException("Listen address must not be empty.", nameof(listenAddress));
        }

        var trimmed = listenAddress.Trim();
        var scheme = "http";

        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            scheme = "http";
            trimmed = trimmed[7..];
        }
        else if (trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            scheme = "https";
            trimmed = trimmed[8..];
        }

        if (trimmed.Contains('/', StringComparison.Ordinal) ||
            trimmed.Contains('?', StringComparison.Ordinal) ||
            trimmed.Contains('#', StringComparison.Ordinal) ||
            trimmed.Contains('@', StringComparison.Ordinal))
        {
            throw new ArgumentException($"Invalid listen address '{listenAddress}'. Expected host:port (e.g. 127.0.0.1:8443).", nameof(listenAddress));
        }

        string host;
        string portText;

        if (trimmed.StartsWith('['))
        {
            var closeIdx = trimmed.IndexOf(']');
            if (closeIdx <= 1 || closeIdx + 2 > trimmed.Length || trimmed[closeIdx + 1] != ':')
            {
                throw new ArgumentException($"Invalid IPv6 listen address '{listenAddress}'. Expected [::1]:port.", nameof(listenAddress));
            }

            host = trimmed[1..closeIdx];
            portText = trimmed[(closeIdx + 2)..];
        }
        else
        {
            var colonIdx = trimmed.LastIndexOf(':');
            if (colonIdx <= 0 || colonIdx == trimmed.Length - 1)
            {
                throw new ArgumentException($"Invalid listen address '{listenAddress}'. Expected host:port (e.g. 127.0.0.1:8443).", nameof(listenAddress));
            }

            host = trimmed[..colonIdx];
            portText = trimmed[(colonIdx + 1)..];
        }

        if (!int.TryParse(portText, out var port) || port is < 0 or > 65535)
        {
            throw new ArgumentException($"Invalid port in listen address '{listenAddress}'.", nameof(listenAddress));
        }

        var isLoopback = HostPolicy.IsLoopbackHost(host);
        if (!isLoopback && !allowNonLoopback)
        {
            throw new InvalidOperationException(
                $"Refusing to bind web UI to non-loopback address '{host}:{port}'. " +
                "Use 127.0.0.1, [::1], or localhost, or pass --unsafe-allow-non-loopback explicitly.");
        }

        var formattedHost = IPAddress.TryParse(host, out var ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{ip}]"
            : host;

        return new ValidatedListenAddress(host, port, $"{scheme}://{formattedHost}:{port}");
    }
}
