using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Hasp.Core;
using Hasp.Daemon;

namespace Hasp.Cli;

/// <summary>
/// MCP JSON-RPC 2.0 stdio server (<c>protocolVersion: "2024-11-05"</c>) with strict 1 MiB
/// line cap. Reads <c>HASP_TOKEN</c> (fallback <c>VAULT_TOKEN</c>) from the environment
/// (never logged) and routes tool calls either over Unix socket to <c>haspd</c> or directly
/// against a local vault directory via <see cref="BrokerService"/>.
/// </summary>
public sealed class McpStdioServer
{
    public const string ProtocolVersion = "2024-11-05";
    public const string ServerName = "hasp";
    public const string ServerVersion = "0.3.0";

    private static readonly JsonSerializerOptions RpcJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    static McpStdioServer()
    {
        RpcJson.Converters.Add(new JsonStringEnumConverter());
    }

    private readonly UnixSocketClient? _socketClient;
    private readonly RemoteBrokerClient? _remoteClient;
    private readonly BrokerService? _localBroker;
    private readonly string? _agentToken;

    public McpStdioServer(UnixSocketClient socketClient, string? agentToken)
    {
        _socketClient = socketClient ?? throw new ArgumentNullException(nameof(socketClient));
        _agentToken = agentToken;
    }

    public McpStdioServer(RemoteBrokerClient remoteClient, string? agentToken)
    {
        _remoteClient = remoteClient ?? throw new ArgumentNullException(nameof(remoteClient));
        _agentToken = agentToken;
    }

    public McpStdioServer(BrokerService localBroker, string? agentToken)
    {
        _localBroker = localBroker ?? throw new ArgumentNullException(nameof(localBroker));
        _agentToken = agentToken;
    }

    public async Task RunAsync(Stream input, Stream output, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        while (!cancellationToken.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await IpcProtocol.ReadLineBoundedAsync(input, IpcProtocol.MaxMessageBytes, cancellationToken).ConfigureAwait(false);
            }
            catch (MessageTooLargeException ex)
            {
                await WriteErrorAsync(output, id: null, -32600, ex.Message, cancellationToken).ConfigureAwait(false);
                continue;
            }
            catch (OperationCanceledException)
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

            JsonDocument doc;
            try
            {
                doc = JsonDocument.Parse(line);
            }
            catch (JsonException ex)
            {
                await WriteErrorAsync(output, id: null, -32700, $"Parse error: {ex.Message}", cancellationToken).ConfigureAwait(false);
                continue;
            }

            using (doc)
            {
                var root = doc.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                {
                    await WriteErrorAsync(output, id: null, -32600, "JSON-RPC request must be an object.", cancellationToken).ConfigureAwait(false);
                    continue;
                }

                var hasId = root.TryGetProperty("id", out var idElem);
                JsonElement? requestId = hasId ? idElem.Clone() : null;

                if (!root.TryGetProperty("method", out var methodProp) || methodProp.ValueKind != JsonValueKind.String)
                {
                    if (hasId)
                    {
                        await WriteErrorAsync(output, requestId, -32600, "Missing or invalid JSON-RPC method.", cancellationToken).ConfigureAwait(false);
                    }

                    continue;
                }

                var method = methodProp.GetString()!;
                JsonElement? paramsElem = root.TryGetProperty("params", out var p) ? p.Clone() : null;

                // JSON-RPC notifications have no "id" and must not receive a response.
                if (!hasId)
                {
                    continue;
                }

                await HandleRequestAsync(output, requestId, method, paramsElem, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleRequestAsync(
        Stream output,
        JsonElement? id,
        string method,
        JsonElement? @params,
        CancellationToken ct)
    {
        switch (method)
        {
            case "initialize":
            {
                var result = new
                {
                    protocolVersion = ProtocolVersion,
                    capabilities = new
                    {
                        tools = new { listChanged = false }
                    },
                    serverInfo = new
                    {
                        name = ServerName,
                        version = ServerVersion
                    }
                };
                await WriteResultAsync(output, id, result, ct).ConfigureAwait(false);
                return;
            }

            case "ping":
            {
                await WriteResultAsync(output, id, new { }, ct).ConfigureAwait(false);
                return;
            }

            case "tools/list":
            {
                await WriteResultAsync(output, id, new { tools = BuildToolDefinitions() }, ct).ConfigureAwait(false);
                return;
            }

            case "tools/call":
            {
                await HandleToolCallAsync(output, id, @params, ct).ConfigureAwait(false);
                return;
            }

            default:
            {
                await WriteErrorAsync(output, id, -32601, $"Method not found: '{method}'.", ct).ConfigureAwait(false);
                return;
            }
        }
    }

    private async Task HandleToolCallAsync(
        Stream output,
        JsonElement? id,
        JsonElement? @params,
        CancellationToken ct)
    {
        if (!@params.HasValue || @params.Value.ValueKind != JsonValueKind.Object)
        {
            await WriteErrorAsync(output, id, -32602, "tools/call requires an object params payload.", ct).ConfigureAwait(false);
            return;
        }

        if (!@params.Value.TryGetProperty("name", out var nameProp) || nameProp.ValueKind != JsonValueKind.String)
        {
            await WriteErrorAsync(output, id, -32602, "tools/call requires a string 'name' parameter.", ct).ConfigureAwait(false);
            return;
        }

        var toolName = nameProp.GetString()!;
        JsonElement? arguments = @params.Value.TryGetProperty("arguments", out var argsProp) && argsProp.ValueKind == JsonValueKind.Object
            ? argsProp.Clone()
            : null;

        try
        {
            (bool ok, object payload) = toolName switch
            {
                "hasp_list" => await InvokeBrokerAsync("list", DeserializeOrDefault<BrokerListRequest>(arguments), ct).ConfigureAwait(false),
                "hasp_http" => await InvokeBrokerAsync("http", DeserializeRequired<BrokerHttpRequest>(arguments, "hasp_http"), ct).ConfigureAwait(false),
                "hasp_exec" => await InvokeBrokerAsync("exec", DeserializeRequired<BrokerExecRequest>(arguments, "hasp_exec"), ct).ConfigureAwait(false),
                "hasp_local_exec" => await HandleLocalExecToolAsync(DeserializeRequired<BrokerLocalExecRequest>(arguments, "hasp_local_exec"), ct).ConfigureAwait(false),
                "hasp_get" => await InvokeBrokerAsync("get", DeserializeRequired<BrokerGetRequest>(arguments, "hasp_get"), ct).ConfigureAwait(false),
                "hasp_request_secret" => await InvokeBrokerAsync("request_secret", DeserializeRequired<BrokerRequestSecretRequest>(arguments, "hasp_request_secret"), ct).ConfigureAwait(false),
                "hasp_audit_summary" => await InvokeBrokerAsync("audit_summary", DeserializeOrDefault<BrokerAuditSummaryRequest>(arguments), ct).ConfigureAwait(false),
                _ => throw new UnknownToolException(toolName)
            };

            var textPayload = JsonSerializer.Serialize(payload, HaspJson.Compact);
            var toolResult = new
            {
                content = new[]
                {
                    new { type = "text", text = textPayload }
                },
                isError = !ok
            };

            await WriteResultAsync(output, id, toolResult, ct).ConfigureAwait(false);
        }
        catch (UnknownToolException ex)
        {
            await WriteErrorAsync(output, id, -32602, $"Unknown tool '{ex.ToolName}'.", ct).ConfigureAwait(false);
        }
        catch (ArgumentException ex)
        {
            await WriteErrorAsync(output, id, -32602, ex.Message, ct).ConfigureAwait(false);
        }
        catch (JsonException ex)
        {
            await WriteErrorAsync(output, id, -32602, $"Invalid tool arguments: {ex.Message}", ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var errPayload = JsonSerializer.Serialize(new
            {
                ok = false,
                error = new { code = "broker_unavailable", message = ex.Message }
            }, HaspJson.Compact);

            await WriteResultAsync(output, id, new
            {
                content = new[] { new { type = "text", text = errPayload } },
                isError = true
            }, ct).ConfigureAwait(false);
        }
    }

    private async Task<(bool Ok, object Payload)> InvokeBrokerAsync(string method, object? requestParams, CancellationToken ct)
    {
        if (_remoteClient is not null)
        {
            var resp = await _remoteClient.SendAsync(method, requestParams, _agentToken, cancellationToken: ct).ConfigureAwait(false);
            if (resp.Ok)
            {
                return (true, resp.Result.HasValue ? (object)resp.Result.Value : new { });
            }

            return (false, new
            {
                ok = false,
                error = resp.Error ?? new IpcError("error", "Remote broker call failed.")
            });
        }

        if (_socketClient is not null)
        {
            var resp = await _socketClient.SendAsync(method, requestParams, _agentToken, cancellationToken: ct).ConfigureAwait(false);
            if (resp.Ok)
            {
                return (true, resp.Result.HasValue ? (object)resp.Result.Value : new { });
            }

            return (false, new
            {
                ok = false,
                error = resp.Error ?? new IpcError("error", "Broker call failed.")
            });
        }

        if (_localBroker is null)
        {
            throw new InvalidOperationException("MCP server has neither a remote URL, daemon socket, nor local broker configured.");
        }

        switch (method)
        {
            case "list":
            {
                var r = _localBroker.List(_agentToken, requestParams as BrokerListRequest);
                return WrapBrokerResult(r);
            }

            case "http":
            {
                var r = await _localBroker.HttpAsync(_agentToken, (BrokerHttpRequest)requestParams!, ct).ConfigureAwait(false);
                return WrapBrokerResult(r);
            }

            case "exec":
            {
                var r = await _localBroker.ExecAsync(_agentToken, (BrokerExecRequest)requestParams!, ct).ConfigureAwait(false);
                return WrapBrokerResult(r);
            }

            case "local_exec_lease":
            {
                var r = await _localBroker.LocalExecLeaseAsync(_agentToken, (BrokerLocalExecLeaseRequest)requestParams!, ct).ConfigureAwait(false);
                return WrapBrokerResult(r);
            }

            case "get":
            {
                var r = await _localBroker.GetAsync(_agentToken, (BrokerGetRequest)requestParams!, ct).ConfigureAwait(false);
                return WrapBrokerResult(r);
            }

            case "request_secret":
            {
                var r = _localBroker.RequestSecret(_agentToken, (BrokerRequestSecretRequest)requestParams!);
                return WrapBrokerResult(r);
            }

            case "audit_summary":
            {
                var r = _localBroker.AuditSummary(_agentToken, requestParams as BrokerAuditSummaryRequest, isAdmin: false);
                return WrapBrokerResult(r);
            }

            default:
                throw new InvalidOperationException($"Unsupported broker method '{method}'.");
        }
    }

    private async Task<(bool Ok, object Payload)> HandleLocalExecToolAsync(BrokerLocalExecRequest request, CancellationToken ct)
    {
        LocalBlindRunner.ValidateRequest(request);

        var leaseReq = new BrokerLocalExecLeaseRequest(
            Command: request.Command,
            Secrets: request.Secrets,
            FileSecrets: request.FileSecrets,
            Reason: request.Reason);

        var (ok, leasePayload) = await InvokeBrokerAsync("local_exec_lease", leaseReq, ct).ConfigureAwait(false);
        if (!ok)
        {
            return (false, leasePayload);
        }

        BrokerLocalExecLeaseResponse? lease = leasePayload switch
        {
            BrokerLocalExecLeaseResponse direct => direct,
            JsonElement elem => elem.Deserialize<BrokerLocalExecLeaseResponse>(HaspJson.Compact),
            _ => null
        };

        if (lease is null)
        {
            return (false, new
            {
                ok = false,
                error = new IpcError("invalid_lease", "Broker returned an empty or malformed local_exec lease.")
            });
        }

        var execResult = await LocalBlindRunner.ExecuteAsync(request, lease, ct).ConfigureAwait(false);
        return (true, execResult);
    }

    private static (bool Ok, object Payload) WrapBrokerResult<T>(BrokerResult<T> result)
    {
        if (result.Ok)
        {
            return (true, result.Value!);
        }

        return (false, new
        {
            ok = false,
            error = new IpcError(result.ErrorCode ?? "error", result.ErrorMessage ?? "Request failed.", result.Decision)
        });
    }

    private static T? DeserializeOrDefault<T>(JsonElement? arguments)
    {
        if (!arguments.HasValue || arguments.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return default;
        }

        return arguments.Value.Deserialize<T>(HaspJson.Compact);
    }

    private static T DeserializeRequired<T>(JsonElement? arguments, string toolName)
    {
        if (!arguments.HasValue || arguments.Value.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException($"Tool '{toolName}' requires an arguments object.");
        }

        return arguments.Value.Deserialize<T>(HaspJson.Compact)
            ?? throw new ArgumentException($"Tool '{toolName}' arguments could not be parsed.");
    }

    private static async Task WriteResultAsync(Stream output, JsonElement? id, object result, CancellationToken ct)
    {
        var envelope = new JsonRpcSuccessResponse("2.0", id, result);
        await WriteRpcLineAsync(output, envelope, ct).ConfigureAwait(false);
    }

    private static async Task WriteErrorAsync(Stream output, JsonElement? id, int code, string message, CancellationToken ct)
    {
        var envelope = new JsonRpcErrorResponse("2.0", id, new JsonRpcError(code, message));
        await WriteRpcLineAsync(output, envelope, ct).ConfigureAwait(false);
    }

    private static async Task WriteRpcLineAsync<T>(Stream output, T payload, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(payload, RpcJson);
        var bytes = Encoding.UTF8.GetBytes(json + "\n");
        await output.WriteAsync(bytes, ct).ConfigureAwait(false);
        await output.FlushAsync(ct).ConfigureAwait(false);
    }

    private static object[] BuildToolDefinitions() =>
    [
        new
        {
            name = "hasp_list",
            description = "List secret metadata (names, scopes, allowed hosts) visible to the authenticated agent profile. Never returns secret values.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    scope = new { type = "string", description = "Optional scope filter (always intersected with profile scopes)." }
                },
                additionalProperties = false
            }
        },
        new
        {
            name = "hasp_http",
            description = "Execute an HTTP request replacing {{secret:NAME}} placeholders server-side. Enforces profile scopes, secret allowed_hosts, no redirects, and multi-encoding response redaction.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    method = new { type = "string", description = "HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)." },
                    url = new { type = "string", description = "Target http/https URL (placeholders are forbidden in host/authority)." },
                    headers = new { type = "object", additionalProperties = new { type = "string" }, description = "Optional HTTP request headers." },
                    body = new { type = "string", description = "Optional HTTP request body." },
                    timeoutSeconds = new { type = "integer", minimum = 1, maximum = 30, description = "Optional timeout in seconds (max 30)." }
                },
                required = new[] { "method", "url" },
                additionalProperties = false
            }
        },
        new
        {
            name = "hasp_exec",
            description = "Run a subprocess on the haspd host without a shell, injecting allowed secrets as environment variables and redacting stdout/stderr. Requires allowExec on the agent profile.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    command = new { type = "string", description = "Executable name or absolute path." },
                    args = new { type = "array", items = new { type = "string" }, description = "Argument list (never contains secret values)." },
                    secrets = new { type = "array", items = new { type = "string" }, description = "Secret handles to inject as environment variables." },
                    timeoutSeconds = new { type = "integer", minimum = 1, maximum = 120, description = "Optional timeout in seconds (max 120)." },
                    workingDirectory = new { type = "string", description = "Optional working directory." }
                },
                required = new[] { "command" },
                additionalProperties = false
            }
        },
        new
        {
            name = "hasp_local_exec",
            description = "Run a local subprocess on THIS host (e.g. sqlcmd, ssh, psql) using secrets leased over HTTPS from haspd without ever exposing secret values to the LLM. Supports env injection ('secrets') and ephemeral 0600 RAM files ('fileSecrets' + '{{file:NAME}}' in args). Redacts stdout/stderr before returning.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    command = new { type = "string", description = "Executable name or absolute path on the local host (shells and env dumpers are blocked unless explicitly allowlisted)." },
                    args = new { type = "array", items = new { type = "string" }, description = "Argument list. May reference '{{file:NAME}}' for fileSecrets; raw '{{secret:...}}' placeholders are forbidden." },
                    secrets = new { type = "array", items = new { type = "string" }, description = "Secret handles to inject strictly as environment variables into the local subprocess." },
                    fileSecrets = new { type = "array", items = new { type = "string" }, description = "Secret handles to materialize as ephemeral 0600 RAM files (e.g. SSH private keys) and shred immediately after exit." },
                    timeoutSeconds = new { type = "integer", minimum = 1, maximum = 120, description = "Optional timeout in seconds (max 120)." },
                    workingDirectory = new { type = "string", description = "Optional working directory on the local host." },
                    reason = new { type = "string", description = "Optional short reason shown to the human if any requested secret requires approval." }
                },
                required = new[] { "command" },
                additionalProperties = false
            }
        },
        new
        {
            name = "hasp_get",
            description = "Read a raw secret value. Denied by default unless BOTH profile and secret allow raw reads, OR the secret enables one-time human approval (break-glass).",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    name = new { type = "string", description = "Secret handle name." },
                    reason = new { type = "string", description = "Short reason shown to the human if approval is required." }
                },
                required = new[] { "name" },
                additionalProperties = false
            }
        },
        new
        {
            name = "hasp_request_secret",
            description = "Ask the human operator to store a missing secret (in Local vault.enc or Bitwarden) via a one-time browser URL so the value never enters chat.",
            inputSchema = new
            {
                type = "object",
                properties = new
                {
                    name = new { type = "string", description = "Secret handle name to request (e.g. stripe_api_key)." },
                    reason = new { type = "string", description = "Why the secret is needed (displayed to the human as agent-authored text)." },
                    description = new { type = "string", description = "Optional short description for the secret." },
                    scopes = new { type = "array", items = new { type = "string" }, description = "Optional requested scopes (constrained to caller profile scopes)." },
                    allowedHosts = new { type = "array", items = new { type = "string" }, description = "Suggested allowed_hosts (e.g. api.stripe.com)." },
                    allowedMethods = new { type = "array", items = new { type = "string" }, description = "Suggested allowed HTTP methods (e.g. GET, POST)." },
                    allowedPaths = new { type = "array", items = new { type = "string" }, description = "Suggested allowed path globs (e.g. /v1/charges/**)." },
                    envVarName = new { type = "string", description = "Optional env var name." },
                    replaceExisting = new { type = "boolean", description = "Set true to request rotating an existing secret." }
                },
                required = new[] { "name", "reason" },
                additionalProperties = false
            }
        },
        new
        {
            name = "hasp_audit_summary",
            description = "Return hash-chain status, request counts, redaction totals, and anomaly flags for the authenticated agent profile.",
            inputSchema = new
            {
                type = "object",
                properties = new { },
                additionalProperties = false
            }
        }
    ];

    private sealed record JsonRpcSuccessResponse(
        [property: JsonPropertyName("jsonrpc")] string JsonRpc,
        [property: JsonPropertyName("id")] JsonElement? Id,
        [property: JsonPropertyName("result")] object Result);

    private sealed record JsonRpcErrorResponse(
        [property: JsonPropertyName("jsonrpc")] string JsonRpc,
        [property: JsonPropertyName("id")] JsonElement? Id,
        [property: JsonPropertyName("error")] JsonRpcError Error);

    private sealed record JsonRpcError(
        [property: JsonPropertyName("code")] int Code,
        [property: JsonPropertyName("message")] string Message);

    private sealed class UnknownToolException(string toolName) : Exception($"Unknown tool '{toolName}'.")
    {
        public string ToolName { get; } = toolName;
    }
}
