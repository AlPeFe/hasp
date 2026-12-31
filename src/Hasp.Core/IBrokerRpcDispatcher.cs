using System.Text.Json;

namespace Hasp.Core;

public sealed record BrokerRpcError(
    string Code,
    string Message,
    AuditDecision? Decision = null);

public sealed record BrokerRpcResponse(
    string? Id,
    bool Ok,
    object? Result = null,
    BrokerRpcError? Error = null);

/// <summary>
/// Clean decoupling seam allowing <c>Hasp.Web</c> to expose remote HTTPS agent RPC
/// (<c>POST /broker/rpc</c>, e.g. behind Cloudflare Tunnel + Access) without a circular
/// project dependency on <c>Hasp.Daemon</c>.
/// </summary>
public interface IBrokerRpcDispatcher
{
    Task<BrokerRpcResponse> DispatchAgentRpcAsync(
        string? requestId,
        string? agentToken,
        string method,
        JsonElement? parameters,
        string? remoteCallerContext = null,
        CancellationToken cancellationToken = default);
}
