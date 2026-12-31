using System.Text;
using System.Text.Json;

namespace Hasp.Core;

/// <summary>
/// Optional, toggleable Telegram Bot API notifier and inline-button callback poller for human approvals.
/// Strictly disabled by default (<c>policy.Telegram.Enabled == false</c>); makes ZERO network calls
/// when disabled. Bot token is stored encrypted in <see cref="VaultStore"/> system secrets, never in
/// <c>policy.json</c>.
/// </summary>
public sealed class TelegramNotifier : IApprovalNotifier, IAsyncDisposable
{
    public const string BotTokenSystemSecretKey = "telegram_bot_token";

    private readonly VaultStore _vault;
    private readonly PolicyEngine _policy;
    private readonly ApprovalCoordinator _approvals;
    private readonly AgenticAuditLog _audit;
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;
    private readonly CancellationTokenSource _cts = new();
    private Task? _pollLoop;
    private long _lastUpdateId;
    private bool _disposed;

    public TelegramNotifier(
        VaultStore vault,
        PolicyEngine policy,
        ApprovalCoordinator approvals,
        AgenticAuditLog audit,
        HttpClient? httpClient = null)
    {
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _approvals = approvals ?? throw new ArgumentNullException(nameof(approvals));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _ownsHttp = httpClient is null;
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    }

    public void StartPollingIfNeeded()
    {
        if (_pollLoop is not null || _disposed)
        {
            return;
        }

        _pollLoop = Task.Run(() => PollLoopAsync(_cts.Token));
    }

    public bool IsActive(out string? botToken, out string? chatId)
    {
        var cfg = _policy.GetTelegramSettings();
        botToken = _vault.GetSystemSecret(BotTokenSystemSecretKey);
        chatId = cfg.ChatId;
        return cfg.Enabled && !string.IsNullOrWhiteSpace(botToken) && !string.IsNullOrWhiteSpace(chatId);
    }

    public async Task NotifyApprovalRequestedAsync(ApprovalRequestView request, CancellationToken cancellationToken = default)
    {
        if (!IsActive(out var botToken, out var chatId))
        {
            return;
        }

        var kindLabel = request.IsRawRead ? "RAW SECRET READ (plaintext)" : $"BLIND {request.Action.ToUpperInvariant()}";
        var targetLine = string.IsNullOrWhiteSpace(request.TargetHost)
            ? ""
            : $"\nTarget: {request.HttpMethod ?? ""} {request.TargetHost}{request.TargetPath ?? ""}".TrimEnd();
        var reasonLine = string.IsNullOrWhiteSpace(request.Reason)
            ? ""
            : $"\nAgent reason: {request.Reason}";
        var webUrl = _policy.GetPublicBaseUrl();
        var linkLine = string.IsNullOrWhiteSpace(webUrl) ? "" : $"\nConsole: {webUrl}";

        var text =
            $"Hasp Approval Required\n" +
            $"Type: {kindLabel}\n" +
            $"Agent: {request.AgentProfile}\n" +
            $"Secret: {request.SecretName}" +
            targetLine +
            reasonLine +
            linkLine;

        var payload = new
        {
            chat_id = chatId,
            text,
            reply_markup = new
            {
                inline_keyboard = new[]
                {
                    new[]
                    {
                        new { text = "Approve", callback_data = $"hasp:approve:{request.Id}" },
                        new { text = "Deny", callback_data = $"hasp:deny:{request.Id}" }
                    }
                }
            }
        };

        using var content = new StringContent(JsonSerializer.Serialize(payload, HaspJson.Compact), Encoding.UTF8, "application/json");
        using var resp = await _http.PostAsync(
            $"https://api.telegram.org/bot{botToken}/sendMessage",
            content,
            cancellationToken).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
    }

    public async Task<(bool Ok, string Message)> SendTestMessageAsync(CancellationToken cancellationToken = default)
    {
        var cfg = _policy.GetTelegramSettings();
        var botToken = _vault.GetSystemSecret(BotTokenSystemSecretKey);
        if (string.IsNullOrWhiteSpace(botToken) || string.IsNullOrWhiteSpace(cfg.ChatId))
        {
            return (false, "Configure bot token and chat ID before sending a test message.");
        }

        try
        {
            var payload = new
            {
                chat_id = cfg.ChatId,
                text = "Hasp: Telegram approval notifications are configured and reachable."
            };
            using var content = new StringContent(JsonSerializer.Serialize(payload, HaspJson.Compact), Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync(
                $"https://api.telegram.org/bot{botToken}/sendMessage",
                content,
                cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return (false, $"Telegram API returned HTTP {(int)resp.StatusCode}.");
            }

            return (true, "Test message sent.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, ex.Message);
        }
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // Zero network traffic whenever Telegram is toggled off or no approvals are pending.
                if (!IsActive(out var botToken, out var expectedChatId) || _approvals.List(pendingOnly: true).Count == 0)
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                    continue;
                }

                var url = $"https://api.telegram.org/bot{botToken}/getUpdates?timeout=10&allowed_updates=%5B%22callback_query%22%5D";
                if (_lastUpdateId > 0)
                {
                    url += $"&offset={_lastUpdateId + 1}";
                }

                using var resp = await _http.GetAsync(url, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
                    continue;
                }

                var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("result", out var results) || results.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (var update in results.EnumerateArray())
                {
                    if (update.TryGetProperty("update_id", out var uidProp) && uidProp.TryGetInt64(out var uid))
                    {
                        _lastUpdateId = Math.Max(_lastUpdateId, uid);
                    }

                    if (!update.TryGetProperty("callback_query", out var cb) || cb.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    var callbackId = cb.TryGetProperty("id", out var cbId) && cbId.ValueKind == JsonValueKind.String ? cbId.GetString() : null;
                    var data = cb.TryGetProperty("data", out var cbData) && cbData.ValueKind == JsonValueKind.String ? cbData.GetString() : null;

                    // Verify callback came strictly from the authorized chat ID.
                    string? fromChatId = null;
                    if (cb.TryGetProperty("message", out var msg) && msg.ValueKind == JsonValueKind.Object &&
                        msg.TryGetProperty("chat", out var chat) && chat.ValueKind == JsonValueKind.Object &&
                        chat.TryGetProperty("id", out var cidProp))
                    {
                        fromChatId = cidProp.ToString();
                    }

                    if (string.IsNullOrWhiteSpace(data) || !string.Equals(fromChatId, expectedChatId, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (data.StartsWith("hasp:approve:", StringComparison.Ordinal) ||
                        data.StartsWith("hasp:deny:", StringComparison.Ordinal))
                    {
                        var approve = data.StartsWith("hasp:approve:", StringComparison.Ordinal);
                        var approvalId = data[(approve ? "hasp:approve:".Length : "hasp:deny:".Length)..];
                        var decided = _approvals.Decide(approvalId, approve, decidedBy: "telegram");

                        if (decided is not null)
                        {
                            _audit.Append(
                                agentProfile: "telegram-admin",
                                action: approve ? "approval.approve" : "approval.deny",
                                decision: AuditDecision.Allow,
                                secretName: decided.SecretName,
                                note: $"id={decided.Id} status={decided.Status}");
                        }

                        if (!string.IsNullOrWhiteSpace(callbackId))
                        {
                            await AnswerCallbackAsync(
                                botToken!,
                                callbackId,
                                decided is null ? "Request expired or not found." : $"Recorded: {decided.Status}",
                                ct).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private async Task AnswerCallbackAsync(string botToken, string callbackId, string text, CancellationToken ct)
    {
        try
        {
            var payload = new { callback_query_id = callbackId, text };
            using var content = new StringContent(JsonSerializer.Serialize(payload, HaspJson.Compact), Encoding.UTF8, "application/json");
            using var _ = await _http.PostAsync($"https://api.telegram.org/bot{botToken}/answerCallbackQuery", content, ct).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort acknowledgement.
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await _cts.CancelAsync().ConfigureAwait(false);
        if (_pollLoop is not null)
        {
            try
            {
                await _pollLoop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected.
            }
        }

        _cts.Dispose();
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }
}
