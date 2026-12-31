using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Hasp.Core;

namespace Hasp.Daemon;

/// <summary>
/// Unix Domain Socket IPC server for <c>haspd</c>.
/// Binds with POSIX mode <c>0660</c>, safely removes stale sockets, enforces a strict 1 MiB
/// per-line message cap, routes agent calls through <see cref="BrokerService"/>, and gates
/// administrative operations behind constant-time admin token verification.
/// </summary>
public sealed class UnixSocketServer : IAsyncDisposable
{
    private const int MaxConcurrentConnections = 64;

    private readonly string _socketPath;
    private readonly VaultStore _vault;
    private readonly PolicyEngine _policy;
    private readonly AgenticAuditLog _audit;
    private readonly BrokerService _broker;
    private readonly string? _adminToken;
    private readonly SemaphoreSlim _connectionSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private Socket? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptLoop;
    private bool _disposed;

    public string SocketPath => _socketPath;

    public UnixSocketServer(
        string socketPath,
        VaultStore vault,
        PolicyEngine policy,
        AgenticAuditLog audit,
        BrokerService broker,
        string? adminToken = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(socketPath);
        _socketPath = Path.GetFullPath(socketPath);
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _broker = broker ?? throw new ArgumentNullException(nameof(broker));
        _adminToken = string.IsNullOrWhiteSpace(adminToken) ? null : adminToken;
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_listener is not null)
        {
            throw new InvalidOperationException("Unix socket server is already started.");
        }

        PrepareSocketPath(_socketPath);

        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            listener.Bind(new UnixDomainSocketEndPoint(_socketPath));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    _socketPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
            }

            listener.Listen(64);
        }
        catch
        {
            listener.Dispose();
            TryDeleteSocketFile(_socketPath);
            throw;
        }

        _listener = listener;
        _cts = new CancellationTokenSource();
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    public async Task StopAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        if (_listener is not null)
        {
            try
            {
                _listener.Dispose();
            }
            catch
            {
                // Ignore close races.
            }

            _listener = null;
        }

        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on shutdown.
            }

            _acceptLoop = null;
        }

        TryDeleteSocketFile(_socketPath);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await StopAsync().ConfigureAwait(false);
        _cts?.Dispose();
        _connectionSlots.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        var listener = _listener!;
        while (!ct.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listener.AcceptAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch
            {
                await Task.Delay(50, ct).ConfigureAwait(false);
                continue;
            }

            await _connectionSlots.WaitAsync(ct).ConfigureAwait(false);
            _ = Task.Run(async () =>
            {
                try
                {
                    await HandleConnectionAsync(client, ct).ConfigureAwait(false);
                }
                finally
                {
                    client.Dispose();
                    _connectionSlots.Release();
                }
            }, CancellationToken.None);
        }
    }

    private async Task HandleConnectionAsync(Socket client, CancellationToken ct)
    {
        using var stream = new NetworkStream(client, ownsSocket: false);

        while (!ct.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await IpcProtocol.ReadLineBoundedAsync(stream, IpcProtocol.MaxMessageBytes, ct).ConfigureAwait(false);
            }
            catch (MessageTooLargeException ex)
            {
                await TryWriteResponseAsync(stream, new IpcResponse(null, false, Error: new IpcError("message_too_large", ex.Message)), ct).ConfigureAwait(false);
                break;
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                break;
            }

            if (line is null)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            IpcRequest? request;
            try
            {
                request = JsonSerializer.Deserialize<IpcRequest>(line, HaspJson.Compact);
            }
            catch (JsonException ex)
            {
                await TryWriteResponseAsync(stream, new IpcResponse(null, false, Error: new IpcError("invalid_json", $"Malformed JSON request: {ex.Message}")), ct).ConfigureAwait(false);
                continue;
            }

            if (request is null || string.IsNullOrWhiteSpace(request.Method))
            {
                await TryWriteResponseAsync(stream, new IpcResponse(request?.Id, false, Error: new IpcError("invalid_request", "IPC method is required.")), ct).ConfigureAwait(false);
                continue;
            }

            var response = await DispatchAsync(request, ct).ConfigureAwait(false);
            if (!await TryWriteResponseAsync(stream, response, ct).ConfigureAwait(false))
            {
                break;
            }
        }
    }

    private async Task<IpcResponse> DispatchAsync(IpcRequest req, CancellationToken ct)
    {
        var method = req.Method.Trim().ToLowerInvariant();

        try
        {
            if (method == "ping")
            {
                return new IpcResponse(req.Id, true, new { status = "ok", server = "haspd" });
            }

            if (method.StartsWith("admin.", StringComparison.Ordinal))
            {
                return HandleAdminMethod(req, method);
            }

            switch (method)
            {
                case "list":
                {
                    var p = DeserializeParams<BrokerListRequest>(req.Params);
                    var res = _broker.List(req.Token, p);
                    return ToIpcResponse(req.Id, res);
                }

                case "http":
                {
                    var p = DeserializeParams<BrokerHttpRequest>(req.Params);
                    if (p is null)
                    {
                        return new IpcResponse(req.Id, false, Error: new IpcError("invalid_request", "Missing http params."));
                    }

                    var res = await _broker.HttpAsync(req.Token, p, ct).ConfigureAwait(false);
                    return ToIpcResponse(req.Id, res);
                }

                case "exec":
                {
                    var p = DeserializeParams<BrokerExecRequest>(req.Params);
                    if (p is null)
                    {
                        return new IpcResponse(req.Id, false, Error: new IpcError("invalid_request", "Missing exec params."));
                    }

                    var res = await _broker.ExecAsync(req.Token, p, ct).ConfigureAwait(false);
                    return ToIpcResponse(req.Id, res);
                }

                case "local_exec_lease":
                {
                    var p = DeserializeParams<BrokerLocalExecLeaseRequest>(req.Params);
                    if (p is null)
                    {
                        return new IpcResponse(req.Id, false, Error: new IpcError("invalid_request", "Missing local_exec_lease params."));
                    }

                    var res = await _broker.LocalExecLeaseAsync(req.Token, p, ct).ConfigureAwait(false);
                    return ToIpcResponse(req.Id, res);
                }

                case "get":
                {
                    var p = DeserializeParams<BrokerGetRequest>(req.Params);
                    if (p is null)
                    {
                        return new IpcResponse(req.Id, false, Error: new IpcError("invalid_request", "Missing get params."));
                    }

                    var res = await _broker.GetAsync(req.Token, p, ct).ConfigureAwait(false);
                    return ToIpcResponse(req.Id, res);
                }

                case "request_secret":
                {
                    var p = DeserializeParams<BrokerRequestSecretRequest>(req.Params);
                    if (p is null)
                    {
                        return new IpcResponse(req.Id, false, Error: new IpcError("invalid_request", "Missing request_secret params."));
                    }

                    var res = _broker.RequestSecret(req.Token, p);
                    return ToIpcResponse(req.Id, res);
                }

                case "audit_summary":
                {
                    var p = DeserializeParams<BrokerAuditSummaryRequest>(req.Params);
                    var isAdmin = IsAdminTokenValid(req.Token);
                    var res = _broker.AuditSummary(req.Token, p, isAdmin: isAdmin);
                    return ToIpcResponse(req.Id, res);
                }

                default:
                    return new IpcResponse(req.Id, false, Error: new IpcError("unknown_method", $"Unknown IPC method '{req.Method}'."));
            }
        }
        catch (ArgumentException ex)
        {
            return new IpcResponse(req.Id, false, Error: new IpcError("invalid_request", ex.Message, AuditDecision.Error));
        }
        catch (KeyNotFoundException ex)
        {
            return new IpcResponse(req.Id, false, Error: new IpcError("not_found", ex.Message, AuditDecision.Error));
        }
        catch (InvalidOperationException ex)
        {
            return new IpcResponse(req.Id, false, Error: new IpcError("operation_denied", ex.Message, AuditDecision.DenyPolicy));
        }
        catch (Exception)
        {
            return new IpcResponse(req.Id, false, Error: new IpcError("internal_error", "Internal daemon error.", AuditDecision.Error));
        }
    }

    private IpcResponse HandleAdminMethod(IpcRequest req, string method)
    {
        if (!IsAdminTokenValid(req.Token))
        {
            _audit.Append("anonymous", method, AuditDecision.DenyPolicy, note: "Admin IPC call rejected (invalid admin token).");
            return new IpcResponse(req.Id, false, Error: new IpcError("unauthorized", "Valid admin token required.", AuditDecision.DenyPolicy));
        }

        switch (method)
        {
            case "admin.secret.set":
            {
                var p = DeserializeParams<AdminSetSecretRequest>(req.Params)
                    ?? throw new ArgumentException("Missing secret parameters.");
                ValidateHostPatterns(p.AllowedHosts);
                var meta = _vault.SetSecret(
                    p.Name,
                    p.Value,
                    p.Description ?? "",
                    p.Scopes,
                    p.AllowedHosts,
                    p.AllowRawRead,
                    p.EnvVarName,
                    p.Tags,
                    p.Backend,
                    p.ExternalRef,
                    p.AllowedMethods,
                    p.AllowedPaths,
                    p.RequireApproval,
                    p.AllowApprovalRawRead,
                    p.AllowLocalExec);
                _audit.Append("admin-ipc", "admin.secret.set", AuditDecision.Allow, secretName: meta.Name);
                return new IpcResponse(req.Id, true, meta);
            }

            case "admin.secret.list":
            {
                var p = DeserializeParams<BrokerListRequest>(req.Params);
                var list = _vault.ListMetadata(p?.Scope);
                return new IpcResponse(req.Id, true, list);
            }

            case "admin.secret.rotate":
            {
                var p = DeserializeParams<AdminRotateSecretRequest>(req.Params)
                    ?? throw new ArgumentException("Missing rotate parameters.");
                var meta = _vault.RotateSecret(p.Name, p.Value);
                _audit.Append("admin-ipc", "admin.secret.rotate", AuditDecision.Allow, secretName: meta.Name, note: $"rotation={meta.RotationCount}");
                return new IpcResponse(req.Id, true, meta);
            }

            case "admin.secret.rm":
            {
                var p = DeserializeParams<AdminRemoveSecretRequest>(req.Params)
                    ?? throw new ArgumentException("Missing secret name.");
                var removed = _vault.RemoveSecret(p.Name);
                _audit.Append("admin-ipc", "admin.secret.rm", removed ? AuditDecision.Allow : AuditDecision.Error, secretName: p.Name);
                return new IpcResponse(req.Id, true, new { removed });
            }

            case "admin.profile.add":
            {
                var p = DeserializeParams<AdminAddProfileRequest>(req.Params)
                    ?? throw new ArgumentException("Missing profile parameters.");
                var (profile, rawToken) = _policy.CreateProfile(p.Name, p.Scopes, p.AllowHttp, p.AllowExec, p.AllowRawRead, p.MaxRequestsPerMinute, p.AllowedExecCommands, p.AllowLocalExec);
                _audit.Append("admin-ipc", "admin.profile.add", AuditDecision.Allow, note: $"profile={profile.Name}");
                return new IpcResponse(req.Id, true, new AdminProfileTokenResponse(profile, rawToken));
            }

            case "admin.profile.revoke_all":
            {
                var count = _policy.RevokeAllProfiles();
                _audit.Append("admin-ipc", "admin.profile.revoke_all", AuditDecision.Allow, note: $"killswitch revoked={count}");
                return new IpcResponse(req.Id, true, new { revokedCount = count });
            }

            case "admin.profile.list":
            {
                var profiles = _policy.ListProfiles(includeRevoked: true);
                return new IpcResponse(req.Id, true, profiles);
            }

            case "admin.profile.revoke":
            {
                var p = DeserializeParams<AdminProfileNameRequest>(req.Params)
                    ?? throw new ArgumentException("Missing profile name.");
                var revoked = _policy.RevokeProfile(p.Name);
                _audit.Append("admin-ipc", "admin.profile.revoke", revoked ? AuditDecision.Allow : AuditDecision.Error, note: $"profile={p.Name}");
                return new IpcResponse(req.Id, true, new { revoked });
            }

            case "admin.profile.rotate_token":
            {
                var p = DeserializeParams<AdminProfileNameRequest>(req.Params)
                    ?? throw new ArgumentException("Missing profile name.");
                var (profile, rawToken) = _policy.RotateProfileToken(p.Name);
                _audit.Append("admin-ipc", "admin.profile.rotate_token", AuditDecision.Allow, note: $"profile={profile.Name}");
                return new IpcResponse(req.Id, true, new AdminProfileTokenResponse(profile, rawToken));
            }

            case "admin.profile.delete":
            {
                var p = DeserializeParams<AdminProfileNameRequest>(req.Params)
                    ?? throw new ArgumentException("Missing profile name.");
                var deleted = _policy.DeleteProfile(p.Name);
                _audit.Append("admin-ipc", "admin.profile.delete", deleted ? AuditDecision.Allow : AuditDecision.Error, note: $"profile={p.Name}");
                return new IpcResponse(req.Id, true, new { deleted });
            }

            case "admin.audit.query":
            {
                var filter = DeserializeParams<AuditQueryFilter>(req.Params);
                return new IpcResponse(req.Id, true, _audit.Query(filter));
            }

            case "admin.audit.verify":
            {
                return new IpcResponse(req.Id, true, _audit.VerifyChain());
            }

            case "admin.audit.summary":
            {
                var p = DeserializeParams<BrokerAuditSummaryRequest>(req.Params);
                return new IpcResponse(req.Id, true, _audit.BuildAgenticSummary(p?.AgentProfile, p?.From, p?.To));
            }

            case "admin.audit.export":
            {
                var p = DeserializeParams<AdminAuditExportRequest>(req.Params) ?? new AdminAuditExportRequest();
                var fmt = p.Format.Trim().ToLowerInvariant();
                var data = fmt switch
                {
                    "json" => _audit.ExportJson(p.Filter),
                    "csv" => _audit.ExportCsv(p.Filter),
                    _ => throw new ArgumentException($"Unsupported audit export format '{p.Format}'. Use json or csv.")
                };
                return new IpcResponse(req.Id, true, new { format = fmt, content = data });
            }

            case "admin.export":
            {
                var p = DeserializeParams<AdminExportRequest>(req.Params) ?? new AdminExportRequest();
                var fmt = p.Format.Trim().ToLowerInvariant();
                AdminExportResponse payload;
                if (fmt == "enc")
                {
                    if (string.IsNullOrWhiteSpace(p.Passphrase))
                    {
                        throw new ArgumentException("Passphrase is required for encrypted export.");
                    }

                    var bytes = VaultExporter.ExportEncrypted(_vault, p.Passphrase, p.Scope);
                    payload = new AdminExportResponse("enc", Convert.ToBase64String(bytes), "application/octet-stream");
                }
                else if (fmt == "json")
                {
                    var text = VaultExporter.ExportJson(_vault, p.IncludeValues, p.Scope);
                    payload = new AdminExportResponse("json", Convert.ToBase64String(Encoding.UTF8.GetBytes(text)), "application/json");
                }
                else if (fmt == "env")
                {
                    var text = VaultExporter.ExportDotEnv(_vault, p.IncludeValues, p.Scope);
                    payload = new AdminExportResponse("env", Convert.ToBase64String(Encoding.UTF8.GetBytes(text)), "text/plain");
                }
                else
                {
                    throw new ArgumentException($"Unsupported export format '{p.Format}'. Use enc, json, or env.");
                }

                _audit.Append("admin-ipc", "admin.export", AuditDecision.Allow, note: $"format={fmt} includeValues={p.IncludeValues}");
                return new IpcResponse(req.Id, true, payload);
            }

            case "admin.import":
            {
                var p = DeserializeParams<AdminImportRequest>(req.Params)
                    ?? throw new ArgumentException("Missing import parameters.");
                var bytes = Convert.FromBase64String(p.BundleBase64);
                var result = VaultExporter.ImportEncrypted(_vault, bytes, p.Passphrase, p.OverwriteExisting);
                _audit.Append("admin-ipc", "admin.import", AuditDecision.Allow, note: $"imported={result.ImportedCount} skipped={result.SkippedCount}");
                return new IpcResponse(req.Id, true, result);
            }

            default:
                return new IpcResponse(req.Id, false, Error: new IpcError("unknown_method", $"Unknown admin IPC method '{req.Method}'."));
        }
    }

    private bool IsAdminTokenValid(string? token) =>
        !string.IsNullOrWhiteSpace(_adminToken) &&
        !string.IsNullOrWhiteSpace(token) &&
        VaultCrypto.FixedTimeEqualsUtf8(token.Trim(), _adminToken);

    private static void ValidateHostPatterns(string[]? hosts)
    {
        if (hosts is null)
        {
            return;
        }

        foreach (var h in hosts)
        {
            if (!string.IsNullOrWhiteSpace(h) && !HostPolicy.IsValidHostPattern(h))
            {
                throw new ArgumentException($"Invalid allowed_hosts pattern '{h}'.");
            }
        }
    }

    private static T? DeserializeParams<T>(JsonElement? element)
    {
        if (!element.HasValue || element.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return default;
        }

        return element.Value.Deserialize<T>(HaspJson.Compact);
    }

    private static IpcResponse ToIpcResponse<T>(string? id, BrokerResult<T> result) =>
        result.Ok
            ? new IpcResponse(id, true, result.Value)
            : new IpcResponse(id, false, Error: new IpcError(result.ErrorCode ?? "error", result.ErrorMessage ?? "Request failed.", result.Decision));

    private static async Task<bool> TryWriteResponseAsync(Stream stream, IpcResponse response, CancellationToken ct)
    {
        try
        {
            await IpcProtocol.WriteLineBoundedAsync(stream, response, IpcProtocol.MaxMessageBytes, ct).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void PrepareSocketPath(string socketPath)
    {
        var dir = Path.GetDirectoryName(socketPath);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(
                    dir,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute);
            }
        }

        if (Directory.Exists(socketPath))
        {
            throw new InvalidOperationException($"Socket path '{socketPath}' is an existing directory.");
        }

        if (!Path.Exists(socketPath))
        {
            return;
        }

        // Check if another daemon is actively listening on this Unix socket.
        if (IsSocketLive(socketPath))
        {
            throw new InvalidOperationException($"Another process is already listening on socket '{socketPath}'.");
        }

        // Only delete stale socket files (refuse deleting non-socket regular files with data).
        var info = new FileInfo(socketPath);
        if (info.Exists && info.Length > 0)
        {
            throw new InvalidOperationException($"Refusing to delete non-empty regular file at socket path '{socketPath}'.");
        }

        File.Delete(socketPath);
    }

    private static bool IsSocketLive(string socketPath)
    {
        try
        {
            using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            probe.Connect(new UnixDomainSocketEndPoint(socketPath));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteSocketFile(string socketPath)
    {
        try
        {
            if (Path.Exists(socketPath) && !Directory.Exists(socketPath))
            {
                File.Delete(socketPath);
            }
        }
        catch
        {
            // Best-effort cleanup on shutdown.
        }
    }
}
