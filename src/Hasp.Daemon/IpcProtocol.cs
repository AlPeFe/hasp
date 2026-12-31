using System.Buffers;
using System.Text;
using System.Text.Json;
using Hasp.Core;

namespace Hasp.Daemon;

public static class IpcProtocol
{
    public const int MaxMessageBytes = 1024 * 1024; // 1 MiB strict line cap
    public const int MaxHttpResponseBytes = 512 * 1024; // 512 KiB
    public const int MaxExecOutputBytes = 512 * 1024; // 512 KiB per stream
    public const int DefaultHttpTimeoutSeconds = 30;
    public const int MaxHttpTimeoutSeconds = 30;
    public const int DefaultExecTimeoutSeconds = 30;
    public const int MaxExecTimeoutSeconds = 120;

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Reads a single UTF-8 newline-delimited JSON message from <paramref name="stream"/>,
    /// enforcing a hard byte limit of <paramref name="maxBytes"/> before decoding.
    /// Returns <c>null</c> on clean EOF before any bytes are read.
    /// Throws <see cref="MessageTooLargeException"/> if the line exceeds <paramref name="maxBytes"/>.
    /// </summary>
    public static async Task<string?> ReadLineBoundedAsync(
        Stream stream,
        int maxBytes = MaxMessageBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (maxBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxBytes));
        }

        using var ms = new MemoryStream(capacity: 256);
        var single = new byte[1];
        var anyRead = false;

        while (true)
        {
            var n = await stream.ReadAsync(single.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                if (!anyRead)
                {
                    return null;
                }

                break;
            }

            anyRead = true;
            var b = single[0];
            if (b == (byte)'\n')
            {
                break;
            }

            if (ms.Length >= maxBytes)
            {
                // Drain until newline or EOF so framed stream stays synchronized or can close cleanly.
                while (true)
                {
                    var drain = await stream.ReadAsync(single.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
                    if (drain == 0 || single[0] == (byte)'\n')
                    {
                        break;
                    }
                }

                throw new MessageTooLargeException($"IPC message exceeded the {maxBytes} byte limit.");
            }

            ms.WriteByte(b);
        }

        var buffer = ms.GetBuffer();
        var length = (int)ms.Length;
        if (length > 0 && buffer[length - 1] == (byte)'\r')
        {
            length--;
        }

        return Utf8NoBom.GetString(buffer, 0, length);
    }

    public static async Task WriteLineBoundedAsync<T>(
        Stream stream,
        T payload,
        int maxBytes = MaxMessageBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload, HaspJson.Compact);
        if (jsonBytes.Length + 1 > maxBytes)
        {
            throw new MessageTooLargeException($"Serialized IPC payload ({jsonBytes.Length} bytes) exceeds {maxBytes} byte limit.");
        }

        var framed = ArrayPool<byte>.Shared.Rent(jsonBytes.Length + 1);
        try
        {
            jsonBytes.CopyTo(framed, 0);
            framed[jsonBytes.Length] = (byte)'\n';
            await stream.WriteAsync(framed.AsMemory(0, jsonBytes.Length + 1), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Array.Clear(framed, 0, jsonBytes.Length + 1);
            ArrayPool<byte>.Shared.Return(framed);
        }
    }
}

public sealed class MessageTooLargeException(string message) : IOException(message);

public sealed record IpcRequest(
    string? Id,
    string? Token,
    string Method,
    JsonElement? Params = null);

public sealed record IpcError(
    string Code,
    string Message,
    AuditDecision? Decision = null);

public sealed record IpcResponse(
    string? Id,
    bool Ok,
    object? Result = null,
    IpcError? Error = null);

public sealed record IpcClientResponse(
    string? Id,
    bool Ok,
    JsonElement? Result = null,
    IpcError? Error = null);

// Agent broker DTOs

public sealed record BrokerListRequest(string? Scope = null);

public sealed record BrokerHttpRequest(
    string Method,
    string Url,
    Dictionary<string, string>? Headers = null,
    string? Body = null,
    int? TimeoutSeconds = null);

public sealed record BrokerHttpResponse(
    int Status,
    Dictionary<string, string[]> Headers,
    string Body,
    int Redactions,
    long DurationMs,
    bool Truncated = false);

public sealed record BrokerExecRequest(
    string Command,
    string[]? Args = null,
    string[]? Secrets = null,
    int? TimeoutSeconds = null,
    string? WorkingDirectory = null);

public sealed record BrokerExecResponse(
    int ExitCode,
    string Stdout,
    string Stderr,
    int Redactions,
    long DurationMs,
    bool TimedOut = false,
    bool Truncated = false);

public sealed record BrokerLocalExecLeaseRequest(
    string Command,
    string[]? Secrets = null,
    string[]? FileSecrets = null,
    string? Reason = null);

public sealed record LeasedSecretItem(
    string Name,
    string EnvVarName,
    string Value);

public sealed record BrokerLocalExecLeaseResponse(
    LeasedSecretItem[] EnvSecrets,
    LeasedSecretItem[] FileSecrets,
    string[]? AllowedExecCommands = null);

public sealed record BrokerLocalExecRequest(
    string Command,
    string[]? Args = null,
    string[]? Secrets = null,
    string[]? FileSecrets = null,
    int? TimeoutSeconds = null,
    string? WorkingDirectory = null,
    string? Reason = null);

public sealed record BrokerGetRequest(string Name, string? Reason = null);

public sealed record BrokerGetResponse(string Name, string Value);

public sealed record BrokerRequestSecretRequest(
    string Name,
    string Reason,
    string? Description = null,
    string[]? Scopes = null,
    string[]? AllowedHosts = null,
    string[]? AllowedMethods = null,
    string[]? AllowedPaths = null,
    string? EnvVarName = null,
    bool ReplaceExisting = false);

public sealed record BrokerRequestSecretResponse(
    string Token,
    string SecretName,
    SecretRequestStatus Status,
    string RequestUrl,
    DateTimeOffset ExpiresAt,
    string Instructions);

public sealed record BrokerAuditSummaryRequest(
    string? AgentProfile = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null);

// Admin IPC DTOs

public sealed record AdminSetSecretRequest(
    string Name,
    string Value,
    string? Description = null,
    string[]? Scopes = null,
    string[]? AllowedHosts = null,
    bool AllowRawRead = false,
    string? EnvVarName = null,
    string[]? Tags = null,
    SecretBackend Backend = SecretBackend.Local,
    string? ExternalRef = null,
    string[]? AllowedMethods = null,
    string[]? AllowedPaths = null,
    bool RequireApproval = false,
    bool AllowApprovalRawRead = false,
    bool AllowLocalExec = false);

public sealed record AdminRotateSecretRequest(string Name, string Value);

public sealed record AdminRemoveSecretRequest(string Name);

public sealed record AdminAddProfileRequest(
    string Name,
    string[] Scopes,
    bool AllowHttp = true,
    bool AllowExec = false,
    bool AllowRawRead = false,
    int MaxRequestsPerMinute = 60,
    string[]? AllowedExecCommands = null,
    bool AllowLocalExec = false);

public sealed record AdminProfileNameRequest(string Name);

public sealed record AdminProfileTokenResponse(AgentProfile Profile, string Token);

public sealed record AdminExportRequest(
    string Format = "enc",
    string? Passphrase = null,
    string? Scope = null,
    bool IncludeValues = false);

public sealed record AdminExportResponse(
    string Format,
    string ContentBase64,
    string ContentType);

public sealed record AdminImportRequest(
    string BundleBase64,
    string Passphrase,
    bool OverwriteExisting = false);

public sealed record AdminAuditExportRequest(
    string Format = "json",
    AuditQueryFilter? Filter = null);
