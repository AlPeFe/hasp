using System.Net.Sockets;
using System.Text.Json;
using Hasp.Core;

namespace Hasp.Daemon;

/// <summary>
/// Thin Unix Domain Socket client for communicating with <c>haspd</c> over line-delimited JSON IPC.
/// </summary>
public sealed class UnixSocketClient
{
    public string SocketPath { get; }
    public TimeSpan ConnectTimeout { get; }

    public UnixSocketClient(string socketPath, TimeSpan? connectTimeout = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(socketPath);
        SocketPath = Path.GetFullPath(socketPath);
        ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(5);
    }

    public async Task<IpcClientResponse> SendAsync(
        string method,
        object? parameters,
        string? token,
        string? requestId = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(method);

        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectCts.CancelAfter(ConnectTimeout);

        await socket.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath), connectCts.Token).ConfigureAwait(false);
        using var stream = new NetworkStream(socket, ownsSocket: false);

        JsonElement? paramElement = parameters is null
            ? null
            : JsonSerializer.SerializeToElement(parameters, HaspJson.Compact);

        var request = new IpcRequest(
            Id: requestId ?? Guid.NewGuid().ToString("N")[..12],
            Token: token,
            Method: method,
            Params: paramElement);

        await IpcProtocol.WriteLineBoundedAsync(stream, request, IpcProtocol.MaxMessageBytes, cancellationToken).ConfigureAwait(false);
        var line = await IpcProtocol.ReadLineBoundedAsync(stream, IpcProtocol.MaxMessageBytes, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(line))
        {
            throw new IOException("Daemon closed the IPC connection without returning a response.");
        }

        return JsonSerializer.Deserialize<IpcClientResponse>(line, HaspJson.Compact)
            ?? throw new InvalidDataException("Failed to deserialize IPC response from daemon.");
    }
}
