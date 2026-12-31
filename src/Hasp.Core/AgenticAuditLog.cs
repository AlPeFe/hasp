using System.Text;
using System.Text.Json;

namespace Hasp.Core;

/// <summary>
/// Tamper-evident, append-only JSONL agentic audit log with SHA-256 hash chaining,
/// chain verification, filtered queries, anomaly detection, and safe JSON/CSV export.
/// </summary>
public sealed class AgenticAuditLog
{
    public const string DefaultAuditFileName = "audit.jsonl";
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly Lock _sync = new();
    private readonly Action<long, string>? _anchorCallback;
    private readonly Func<AuditAnchor?>? _anchorProvider;
    private long _lastSeq;
    private string _lastHash = GenesisHash;
    private long _knownFileLength = -1;

    public string AuditFilePath { get; }

    public AgenticAuditLog(
        string auditFilePath,
        Action<long, string>? anchorCallback = null,
        Func<AuditAnchor?>? anchorProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(auditFilePath);
        AuditFilePath = Path.GetFullPath(auditFilePath);
        _anchorCallback = anchorCallback;
        _anchorProvider = anchorProvider;
        SyncTailLocked();
    }

    public static AgenticAuditLog OpenInDirectory(
        string directory,
        Action<long, string>? anchorCallback = null,
        Func<AuditAnchor?>? anchorProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        var fullDir = Path.GetFullPath(directory);
        HaspFileIo.EnsurePrivateDirectory(fullDir);
        return new AgenticAuditLog(Path.Combine(fullDir, DefaultAuditFileName), anchorCallback, anchorProvider);
    }

    public static AgenticAuditLog OpenAnchored(string directory, VaultStore vault)
    {
        ArgumentNullException.ThrowIfNull(vault);
        return OpenInDirectory(
            directory,
            anchorCallback: (seq, hash) => vault.SetAuditAnchor(seq, hash),
            anchorProvider: () => vault.GetAuditAnchor());
    }

    public AuditEvent Append(
        string agentProfile,
        string action,
        AuditDecision decision,
        string? secretName = null,
        string? targetHost = null,
        int redactionsCount = 0,
        long durationMs = 0,
        string? note = null,
        DateTimeOffset? timestamp = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(agentProfile);
        ArgumentException.ThrowIfNullOrWhiteSpace(action);

        lock (_sync)
        {
            SyncTailLocked();

            var seq = _lastSeq + 1;
            var ts = (timestamp ?? DateTimeOffset.UtcNow).ToUniversalTime();
            var prevHash = _lastHash;

            var draft = new AuditEvent(
                Seq: seq,
                Timestamp: ts,
                AgentProfile: agentProfile,
                Action: action,
                SecretName: secretName,
                TargetHost: targetHost,
                Decision: decision,
                RedactionsCount: Math.Max(0, redactionsCount),
                DurationMs: Math.Max(0, durationMs),
                PrevHash: prevHash,
                EntryHash: string.Empty,
                Note: note);

            var entryHash = ComputeEntryHash(draft);
            var completed = draft with { EntryHash = entryHash };

            var line = JsonSerializer.Serialize(completed, HaspJson.Compact);
            HaspFileIo.AppendLinePrivate(AuditFilePath, line);

            _lastSeq = seq;
            _lastHash = entryHash;
            _knownFileLength = new FileInfo(AuditFilePath).Length;
            _anchorCallback?.Invoke(seq, entryHash);
            return completed;
        }
    }

    /// <summary>
    /// Verifies the full SHA-256 hash chain across every line in <c>audit.jsonl</c>, plus optional
    /// vault-stored anchor verification to detect whole-file deletion, truncation, or rebuilds.
    /// Reports the exact first broken sequence number on any modification, deletion, insertion, or reordering.
    /// </summary>
    public AuditVerificationResult VerifyChain(AuditAnchor? expectedAnchor = null)
    {
        var anchor = expectedAnchor ?? _anchorProvider?.Invoke();

        lock (_sync)
        {
            if (!File.Exists(AuditFilePath))
            {
                if (anchor is not null && anchor.LastSeq > 0)
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: 0,
                        FirstBrokenSeq: 1,
                        ErrorMessage: $"Audit log is missing, but vault anchor expects at least sequence {anchor.LastSeq}.");
                }

                return new AuditVerificationResult(true, 0, null, null);
            }

            var lines = File.ReadAllLines(AuditFilePath, Encoding.UTF8);
            long expectedSeq = 1;
            var expectedPrevHash = GenesisHash;
            long count = 0;
            string? observedAnchorHash = null;

            foreach (var rawLine in lines)
            {
                if (string.IsNullOrWhiteSpace(rawLine))
                {
                    if (lines.Length == 1)
                    {
                        if (anchor is not null && anchor.LastSeq > 0)
                        {
                            return new AuditVerificationResult(
                                IsValid: false,
                                TotalEvents: 0,
                                FirstBrokenSeq: 1,
                                ErrorMessage: $"Audit log was emptied, but vault anchor expects at least sequence {anchor.LastSeq}.");
                        }

                        return new AuditVerificationResult(true, 0, null, null);
                    }

                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: expectedSeq,
                        ErrorMessage: $"Unexpected blank line at expected sequence {expectedSeq}.");
                }

                AuditEvent? ev;
                try
                {
                    ev = JsonSerializer.Deserialize<AuditEvent>(rawLine, HaspJson.Compact);
                }
                catch (JsonException ex)
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: expectedSeq,
                        ErrorMessage: $"Malformed JSON at expected sequence {expectedSeq}: {ex.Message}");
                }

                if (ev is null)
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: expectedSeq,
                        ErrorMessage: $"Null audit entry at expected sequence {expectedSeq}.");
                }

                if (ev.Seq != expectedSeq)
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: expectedSeq,
                        ErrorMessage: $"Sequence mismatch: expected {expectedSeq}, found {ev.Seq}.");
                }

                if (!VaultCrypto.FixedTimeEqualsUtf8(ev.PrevHash, expectedPrevHash))
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: ev.Seq,
                        ErrorMessage: $"Previous hash mismatch at sequence {ev.Seq}.");
                }

                var recomputed = ComputeEntryHash(ev);
                if (!VaultCrypto.FixedTimeEqualsUtf8(ev.EntryHash, recomputed))
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: ev.Seq,
                        ErrorMessage: $"Entry hash mismatch (tampered payload) at sequence {ev.Seq}.");
                }

                if (anchor is not null && ev.Seq == anchor.LastSeq)
                {
                    observedAnchorHash = ev.EntryHash;
                }

                expectedPrevHash = ev.EntryHash;
                expectedSeq++;
                count++;
            }

            if (anchor is not null && anchor.LastSeq > 0)
            {
                if (count < anchor.LastSeq)
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: count + 1,
                        ErrorMessage: $"Audit log truncated: has {count} entries, but vault anchor expects at least sequence {anchor.LastSeq}.");
                }

                if (observedAnchorHash is null || !VaultCrypto.FixedTimeEqualsUtf8(observedAnchorHash, anchor.LastHash))
                {
                    return new AuditVerificationResult(
                        IsValid: false,
                        TotalEvents: count,
                        FirstBrokenSeq: anchor.LastSeq,
                        ErrorMessage: $"Audit log rebuilt or tampered: entry at anchored sequence {anchor.LastSeq} does not match vault anchor hash.");
                }
            }

            return new AuditVerificationResult(true, count, null, null);
        }
    }

    public IReadOnlyList<AuditEvent> Query(AuditQueryFilter? filter = null)
    {
        var events = ReadAllEvents();
        if (filter is null)
        {
            return events;
        }

        IEnumerable<AuditEvent> query = events;

        if (!string.IsNullOrWhiteSpace(filter.AgentProfile))
        {
            query = query.Where(e =>
                string.Equals(e.AgentProfile, filter.AgentProfile.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filter.SecretName))
        {
            query = query.Where(e =>
                string.Equals(e.SecretName, filter.SecretName.Trim(), StringComparison.Ordinal));
        }

        if (filter.Decision.HasValue)
        {
            query = query.Where(e => e.Decision == filter.Decision.Value);
        }

        if (!string.IsNullOrWhiteSpace(filter.Action))
        {
            query = query.Where(e =>
                string.Equals(e.Action, filter.Action.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (filter.From.HasValue)
        {
            query = query.Where(e => e.Timestamp >= filter.From.Value);
        }

        if (filter.To.HasValue)
        {
            query = query.Where(e => e.Timestamp <= filter.To.Value);
        }

        var list = query.ToList();
        if (filter.Limit.HasValue && filter.Limit.Value > 0 && list.Count > filter.Limit.Value)
        {
            return list.Skip(list.Count - filter.Limit.Value).ToArray();
        }

        return list;
    }

    public AgenticAuditSummary BuildAgenticSummary(
        string? agentProfileFilter = null,
        DateTimeOffset? from = null,
        DateTimeOffset? to = null)
    {
        var verification = VerifyChain();
        var events = Query(new AuditQueryFilter(
            AgentProfile: agentProfileFilter,
            From: from,
            To: to));

        var now = DateTimeOffset.UtcNow;
        var perAgentList = new List<AgentAuditStats>();
        var anomalies = new List<AuditAnomaly>();

        if (!verification.IsValid)
        {
            anomalies.Add(new AuditAnomaly(
                Severity: "critical",
                Code: "AUDIT_CHAIN_BROKEN",
                AgentProfile: "system",
                Description: verification.ErrorMessage ?? $"Audit hash chain broken at sequence {verification.FirstBrokenSeq}.",
                Count: 1,
                DetectedAt: now));
        }

        foreach (var group in events.GroupBy(static e => e.AgentProfile, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(static g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var agentEvents = group.ToList();
            long total = agentEvents.Count;
            long allowed = agentEvents.Count(static e => e.Decision == AuditDecision.Allow);
            long denyHost = agentEvents.Count(static e => e.Decision is AuditDecision.DenyHost or AuditDecision.DenyPath);
            long denyScope = agentEvents.Count(static e => e.Decision == AuditDecision.DenyScope);
            long denyPolicy = agentEvents.Count(static e => e.Decision is AuditDecision.DenyPolicy or AuditDecision.DenyApproval);
            long denyRate = agentEvents.Count(static e => e.Decision == AuditDecision.DenyRateLimit);
            long errors = agentEvents.Count(static e => e.Decision == AuditDecision.Error);
            long denied = denyHost + denyScope + denyPolicy + denyRate;
            long redactions = agentEvents.Sum(static e => (long)e.RedactionsCount);
            var avgDuration = total > 0 ? Math.Round(agentEvents.Average(static e => e.DurationMs), 2) : 0.0;
            var lastSeen = agentEvents.Max(static e => e.Timestamp);
            var agentName = agentEvents[^1].AgentProfile;

            perAgentList.Add(new AgentAuditStats(
                AgentProfile: agentName,
                TotalRequests: total,
                AllowedCount: allowed,
                DeniedCount: denied,
                DenyHostCount: denyHost,
                DenyScopeCount: denyScope,
                DenyPolicyCount: denyPolicy,
                DenyRateLimitCount: denyRate,
                ErrorCount: errors,
                TotalRedactions: redactions,
                AvgDurationMs: avgDuration,
                LastSeenAt: lastSeen));

            if (denyHost >= 3)
            {
                anomalies.Add(new AuditAnomaly(
                    Severity: "high",
                    Code: "HOST_EXFIL_BURST",
                    AgentProfile: agentName,
                    Description: $"Repeated unauthorized host attempts ({denyHost} DenyHost events) indicate possible prompt-injection exfiltration.",
                    Count: (int)denyHost,
                    DetectedAt: lastSeen));
            }

            if (denyScope >= 3)
            {
                anomalies.Add(new AuditAnomaly(
                    Severity: denyScope >= 5 ? "high" : "medium",
                    Code: "SCOPE_PROBE_BURST",
                    AgentProfile: agentName,
                    Description: $"Repeated out-of-scope secret access attempts ({denyScope} DenyScope events).",
                    Count: (int)denyScope,
                    DetectedAt: lastSeen));
            }

            var rawReadDenies = agentEvents.Count(static e =>
                e.Decision == AuditDecision.DenyPolicy &&
                string.Equals(e.Action, "get", StringComparison.OrdinalIgnoreCase));
            if (rawReadDenies >= 2)
            {
                anomalies.Add(new AuditAnomaly(
                    Severity: "medium",
                    Code: "RAW_READ_ATTEMPTS",
                    AgentProfile: agentName,
                    Description: $"Repeated denied raw secret read attempts ({rawReadDenies} hasp_get denials).",
                    Count: rawReadDenies,
                    DetectedAt: lastSeen));
            }

            if (denyRate >= 1)
            {
                anomalies.Add(new AuditAnomaly(
                    Severity: "medium",
                    Code: "RATE_LIMIT_HIT",
                    AgentProfile: agentName,
                    Description: $"Agent hit configured rate limit ({denyRate} DenyRateLimit events).",
                    Count: (int)denyRate,
                    DetectedAt: lastSeen));
            }

            if (redactions >= 5)
            {
                anomalies.Add(new AuditAnomaly(
                    Severity: "medium",
                    Code: "HIGH_REDACTION_ACTIVITY",
                    AgentProfile: agentName,
                    Description: $"Secrets were redacted {redactions} times from responses/output for this agent.",
                    Count: (int)redactions,
                    DetectedAt: lastSeen));
            }
        }

        return new AgenticAuditSummary(
            GeneratedAt: now,
            TotalEvents: events.Count,
            TotalAllowed: events.Count(static e => e.Decision == AuditDecision.Allow),
            TotalDenied: events.Count(static e => e.Decision is AuditDecision.DenyScope
                or AuditDecision.DenyHost
                or AuditDecision.DenyPath
                or AuditDecision.DenyPolicy
                or AuditDecision.DenyApproval
                or AuditDecision.DenyRateLimit),
            TotalRedactions: events.Sum(static e => (long)e.RedactionsCount),
            ChainValid: verification.IsValid,
            FirstBrokenSeq: verification.FirstBrokenSeq,
            PerAgent: perAgentList.ToArray(),
            Anomalies: anomalies.ToArray());
    }

    public string ExportJson(AuditQueryFilter? filter = null)
    {
        var events = Query(filter);
        return JsonSerializer.Serialize(events, HaspJson.Indented);
    }

    /// <summary>
    /// Exports filtered audit events to RFC 4180 CSV with spreadsheet formula injection protection
    /// (prefixes values beginning with =, +, -, @, tab, or CR with a single quote).
    /// </summary>
    public string ExportCsv(AuditQueryFilter? filter = null)
    {
        var events = Query(filter);
        var sb = new StringBuilder();
        sb.AppendLine("seq,timestamp,agent_profile,action,secret_name,target_host,decision,redactions_count,duration_ms,prev_hash,entry_hash,note");

        foreach (var ev in events)
        {
            sb.Append(ev.Seq).Append(',')
              .Append(EscapeCsvField(ev.Timestamp.ToUniversalTime().ToString("O"))).Append(',')
              .Append(EscapeCsvField(ev.AgentProfile)).Append(',')
              .Append(EscapeCsvField(ev.Action)).Append(',')
              .Append(EscapeCsvField(ev.SecretName)).Append(',')
              .Append(EscapeCsvField(ev.TargetHost)).Append(',')
              .Append(EscapeCsvField(ev.Decision.ToString())).Append(',')
              .Append(ev.RedactionsCount).Append(',')
              .Append(ev.DurationMs).Append(',')
              .Append(EscapeCsvField(ev.PrevHash)).Append(',')
              .Append(EscapeCsvField(ev.EntryHash)).Append(',')
              .Append(EscapeCsvField(ev.Note))
              .AppendLine();
        }

        return sb.ToString();
    }

    public static string ComputeEntryHash(AuditEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);

        var canonical = new CanonicalAuditPayload(
            Seq: ev.Seq,
            Timestamp: ev.Timestamp.ToUniversalTime().ToString("O"),
            AgentProfile: ev.AgentProfile,
            Action: ev.Action,
            SecretName: ev.SecretName,
            TargetHost: ev.TargetHost,
            Decision: ev.Decision,
            RedactionsCount: ev.RedactionsCount,
            DurationMs: ev.DurationMs,
            PrevHash: ev.PrevHash,
            Note: ev.Note);

        var canonicalJson = JsonSerializer.Serialize(canonical, HaspJson.Compact);
        return VaultCrypto.ComputeSha256Hex($"{ev.PrevHash}|{canonicalJson}");
    }

    public static string EscapeCsvField(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var safe = NeutralizeCsvFormula(value);
        if (safe.IndexOfAny([',', '"', '\r', '\n']) >= 0)
        {
            return "\"" + safe.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
        }

        return safe;
    }

    private static string NeutralizeCsvFormula(string value)
    {
        if (value.Length == 0)
        {
            return value;
        }

        var first = value[0];
        if (first is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            return "'" + value;
        }

        // Also defend against leading spaces before a formula trigger character.
        var trimmedStart = value.TrimStart(' ');
        if (trimmedStart.Length > 0 && trimmedStart[0] is '=' or '+' or '-' or '@')
        {
            return "'" + value;
        }

        return value;
    }

    private IReadOnlyList<AuditEvent> ReadAllEvents()
    {
        lock (_sync)
        {
            if (!File.Exists(AuditFilePath))
            {
                return [];
            }

            var results = new List<AuditEvent>();
            foreach (var line in File.ReadLines(AuditFilePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    var ev = JsonSerializer.Deserialize<AuditEvent>(line, HaspJson.Compact);
                    if (ev is not null)
                    {
                        results.Add(ev);
                    }
                }
                catch (JsonException)
                {
                    // VerifyChain() surfaces corruption explicitly; Query skips unparseable lines.
                }
            }

            return results;
        }
    }

    private void SyncTailLocked()
    {
        if (!File.Exists(AuditFilePath))
        {
            _lastSeq = 0;
            _lastHash = GenesisHash;
            _knownFileLength = 0;
            return;
        }

        var info = new FileInfo(AuditFilePath);
        if (info.Length == _knownFileLength && _knownFileLength >= 0)
        {
            return;
        }

        long lastSeq = 0;
        var lastHash = GenesisHash;

        foreach (var line in File.ReadLines(AuditFilePath, Encoding.UTF8))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                var ev = JsonSerializer.Deserialize<AuditEvent>(line, HaspJson.Compact);
                if (ev is not null)
                {
                    lastSeq = ev.Seq;
                    lastHash = ev.EntryHash;
                }
            }
            catch (JsonException)
            {
                // Keep scanning; VerifyChain reports tamper.
            }
        }

        _lastSeq = lastSeq;
        _lastHash = lastHash;
        _knownFileLength = info.Length;
    }

    private sealed record CanonicalAuditPayload(
        long Seq,
        string Timestamp,
        string AgentProfile,
        string Action,
        string? SecretName,
        string? TargetHost,
        AuditDecision Decision,
        int RedactionsCount,
        long DurationMs,
        string PrevHash,
        string? Note);
}
