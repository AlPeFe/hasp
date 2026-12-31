namespace Hasp.Core;

public sealed record ApprovalRequestView(
    string Id,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    string AgentProfile,
    string Action,
    string SecretName,
    string? TargetHost,
    string? HttpMethod,
    string? TargetPath,
    string? Reason,
    bool IsRawRead,
    ApprovalStatus Status,
    string? DecidedBy,
    DateTimeOffset? DecidedAt);

public interface IApprovalNotifier
{
    Task NotifyApprovalRequestedAsync(ApprovalRequestView request, CancellationToken cancellationToken = default);
}

/// <summary>
/// Thread-safe human-in-the-loop approval coordinator for both blind broker actions (<c>ask</c>)
/// and one-time break-glass raw reads (<c>ask_raw</c>).
/// Pending requests time out fail-closed after the configured timeout (default 180s).
/// </summary>
public sealed class ApprovalCoordinator
{
    private const int MaxRetainedHistory = 200;

    private readonly Lock _sync = new();
    private readonly Dictionary<string, ApprovalEntry> _entries = new(StringComparer.Ordinal);
    private readonly List<string> _order = [];
    private IApprovalNotifier? _notifier;

    public void SetNotifier(IApprovalNotifier? notifier)
    {
        lock (_sync)
        {
            _notifier = notifier;
        }
    }

    public async Task<(bool Approved, ApprovalRequestView Record)> RequestApprovalAsync(
        string agentProfile,
        string action,
        string secretName,
        string? targetHost,
        string? httpMethod,
        string? targetPath,
        string? reason,
        bool isRawRead,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        var id = "apr_" + VaultCrypto.ToBase64Url(VaultCrypto.GenerateRandomBytes(12));
        var safeReason = string.IsNullOrWhiteSpace(reason)
            ? null
            : (reason.Trim().Length > 300 ? reason.Trim()[..300] : reason.Trim());

        var view = new ApprovalRequestView(
            Id: id,
            CreatedAt: now,
            ExpiresAt: now.Add(timeout),
            AgentProfile: agentProfile,
            Action: action,
            SecretName: secretName,
            TargetHost: targetHost,
            HttpMethod: httpMethod,
            TargetPath: targetPath,
            Reason: safeReason,
            IsRawRead: isRawRead,
            Status: ApprovalStatus.Pending,
            DecidedBy: null,
            DecidedAt: null);

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entry = new ApprovalEntry(view, tcs);

        IApprovalNotifier? notifier;
        lock (_sync)
        {
            _entries[id] = entry;
            _order.Add(id);
            PruneLocked();
            notifier = _notifier;
        }

        if (notifier is not null)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await notifier.NotifyApprovalRequestedAsync(view, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Notification failure never breaks web approval flow.
                }
            }, CancellationToken.None);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            var approved = await tcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            lock (_sync)
            {
                return (approved, entry.View);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            lock (_sync)
            {
                if (entry.View.Status == ApprovalStatus.Pending)
                {
                    entry.View = entry.View with
                    {
                        Status = ApprovalStatus.Expired,
                        DecidedBy = "timeout",
                        DecidedAt = DateTimeOffset.UtcNow
                    };
                }

                tcs.TrySetResult(false);
                return (false, entry.View);
            }
        }
    }

    public ApprovalRequestView? Decide(string id, bool approve, string decidedBy = "admin")
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return null;
        }

        lock (_sync)
        {
            if (!_entries.TryGetValue(id.Trim(), out var entry))
            {
                return null;
            }

            if (entry.View.Status != ApprovalStatus.Pending)
            {
                return entry.View;
            }

            if (entry.View.ExpiresAt <= DateTimeOffset.UtcNow)
            {
                entry.View = entry.View with
                {
                    Status = ApprovalStatus.Expired,
                    DecidedBy = "timeout",
                    DecidedAt = DateTimeOffset.UtcNow
                };
                entry.Completion.TrySetResult(false);
                return entry.View;
            }

            entry.View = entry.View with
            {
                Status = approve ? ApprovalStatus.Approved : ApprovalStatus.Denied,
                DecidedBy = string.IsNullOrWhiteSpace(decidedBy) ? "admin" : decidedBy.Trim(),
                DecidedAt = DateTimeOffset.UtcNow
            };
            entry.Completion.TrySetResult(approve);
            return entry.View;
        }
    }

    public IReadOnlyList<ApprovalRequestView> List(bool pendingOnly = false)
    {
        var now = DateTimeOffset.UtcNow;
        lock (_sync)
        {
            var list = new List<ApprovalRequestView>();
            for (var i = _order.Count - 1; i >= 0; i--)
            {
                if (!_entries.TryGetValue(_order[i], out var entry))
                {
                    continue;
                }

                if (entry.View.Status == ApprovalStatus.Pending && entry.View.ExpiresAt <= now)
                {
                    entry.View = entry.View with
                    {
                        Status = ApprovalStatus.Expired,
                        DecidedBy = "timeout",
                        DecidedAt = now
                    };
                    entry.Completion.TrySetResult(false);
                }

                if (!pendingOnly || entry.View.Status == ApprovalStatus.Pending)
                {
                    list.Add(entry.View);
                }
            }

            return list;
        }
    }

    private void PruneLocked()
    {
        while (_order.Count > MaxRetainedHistory)
        {
            var oldest = _order[0];
            if (_entries.TryGetValue(oldest, out var entry) && entry.View.Status == ApprovalStatus.Pending)
            {
                break;
            }

            _order.RemoveAt(0);
            _entries.Remove(oldest);
        }
    }

    private sealed class ApprovalEntry(ApprovalRequestView view, TaskCompletionSource<bool> completion)
    {
        public ApprovalRequestView View { get; set; } = view;
        public TaskCompletionSource<bool> Completion { get; } = completion;
    }
}
