using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Hasp.Core;
using Xunit;

namespace Hasp.Tests;

public sealed class CoreTests : IDisposable
{
    private readonly string _tempDir;

    public CoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"hasp-core-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private string SubDir(string name)
    {
        var path = Path.Combine(_tempDir, name);
        Directory.CreateDirectory(path);
        return path;
    }

    // -------------------------------------------------------------------------
    // 1. VaultCrypto
    // -------------------------------------------------------------------------

    [Fact]
    public void VaultCrypto_AesGcm_RoundTrip_And_SingleByteTamperFails()
    {
        var key = VaultCrypto.GenerateMasterKey();
        var plaintext = Encoding.UTF8.GetBytes("top-secret-api-key-987654321");
        var extraAad = "header-context-v1"u8.ToArray();

        var envelope = VaultCrypto.Encrypt(key, plaintext, VaultCrypto.PurposeVaultPayload, extraAad);
        var decrypted = VaultCrypto.Decrypt(key, envelope, VaultCrypto.PurposeVaultPayload, extraAad);

        Assert.Equal(plaintext, decrypted);

        // Wrong purpose or wrong AAD must fail
        Assert.ThrowsAny<CryptographicException>(() =>
            VaultCrypto.Decrypt(key, envelope, VaultCrypto.PurposeExportBundle, extraAad));
        Assert.ThrowsAny<CryptographicException>(() =>
            VaultCrypto.Decrypt(key, envelope, VaultCrypto.PurposeVaultPayload, "tampered-aad"u8));

        // Flipping any single byte across magic, version, nonce, tag, or ciphertext must fail
        for (var i = 0; i < envelope.Length; i++)
        {
            var tampered = (byte[])envelope.Clone();
            tampered[i] ^= 0x01;
            Assert.ThrowsAny<CryptographicException>(() =>
                VaultCrypto.Decrypt(key, tampered, VaultCrypto.PurposeVaultPayload, extraAad));
        }
    }

    [Fact]
    public void VaultCrypto_HkdfSubkeys_AreDomainSeparated_And_Pbkdf2IsDeterministic()
    {
        var master = VaultCrypto.GenerateMasterKey();
        var kVault = VaultCrypto.DeriveSubkey(master, VaultCrypto.PurposeVaultPayload);
        var kAudit = VaultCrypto.DeriveSubkey(master, VaultCrypto.PurposeAuditHmac);
        var kExport = VaultCrypto.DeriveSubkey(master, VaultCrypto.PurposeExportBundle);

        Assert.Equal(32, kVault.Length);
        Assert.NotEqual(kVault, kAudit);
        Assert.NotEqual(kVault, kExport);
        Assert.NotEqual(kAudit, kExport);
        Assert.Equal(kVault, VaultCrypto.DeriveSubkey(master, VaultCrypto.PurposeVaultPayload));

        var salt = VaultCrypto.GenerateRandomBytes(32);
        var derived1 = VaultCrypto.DeriveKeyFromPassphrase("correct-horse-battery-staple", salt, VaultCrypto.Pbkdf2Iterations);
        var derived2 = VaultCrypto.DeriveKeyFromPassphrase("correct-horse-battery-staple", salt, VaultCrypto.Pbkdf2Iterations);
        var derivedOther = VaultCrypto.DeriveKeyFromPassphrase("wrong-passphrase", salt, VaultCrypto.Pbkdf2Iterations);

        Assert.Equal(derived1, derived2);
        Assert.NotEqual(derived1, derivedOther);
        Assert.True(VaultCrypto.FixedTimeEquals(derived1, derived2));
        Assert.False(VaultCrypto.FixedTimeEquals(derived1, derivedOther));

        VaultCrypto.ZeroMemory(derived1);
        Assert.All(derived1, b => Assert.Equal(0, b));
    }

    [Fact]
    public void VaultCrypto_GenerateAgentToken_HasExpectedFormatAndHash()
    {
        var (token, prefix, hash) = VaultCrypto.GenerateAgentToken();

        Assert.StartsWith("hsp_", token, StringComparison.Ordinal);
        Assert.StartsWith(prefix + "_", token, StringComparison.Ordinal);
        Assert.Equal(12, prefix.Length); // "hsp_" + 8 chars
        Assert.Equal(64, hash.Length);
        Assert.Equal(VaultCrypto.ComputeSha256Hex(token), hash);
    }

    // -------------------------------------------------------------------------
    // 2. Models & Validation
    // -------------------------------------------------------------------------

    [Fact]
    public void Models_SecretEntryToString_NeverExposesValue_And_NameValidationEnforced()
    {
        var entry = new SecretEntry(
            Name: "github-api",
            Value: "ghp_SUPER_SENSITIVE_VALUE_999",
            Description: "GitHub token",
            Scopes: ["shared"],
            AllowedHosts: ["api.github.com"],
            AllowRawRead: false,
            EnvVarName: "GITHUB_TOKEN",
            Tags: ["ci"],
            CreatedAt: DateTimeOffset.UtcNow,
            UpdatedAt: DateTimeOffset.UtcNow,
            RotationCount: 0);

        Assert.DoesNotContain("ghp_SUPER_SENSITIVE_VALUE_999", entry.ToString(), StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", entry.ToString(), StringComparison.Ordinal);

        var meta = entry.ToMetadata();
        Assert.Equal("github-api", meta.Name);
        Assert.Equal(["api.github.com"], meta.AllowedHosts);

        Assert.Throws<ArgumentException>(() => NameValidation.ValidateSecretName("../etc/passwd"));
        Assert.Throws<ArgumentException>(() => NameValidation.ValidateSecretName("bad name"));
        Assert.Throws<ArgumentException>(() => NameValidation.ValidateSecretName("{{secret:x}}"));
        Assert.Throws<ArgumentException>(() => NameValidation.ValidateEnvVarName("1BAD_VAR"));
    }

    // -------------------------------------------------------------------------
    // 3. VaultStore
    // -------------------------------------------------------------------------

    [Fact]
    public void VaultStore_KeyFileMode_CrudRotatePermissionsAndTamperDetection()
    {
        var dir = SubDir("vault-keyfile");
        using (var vault = VaultStore.InitializeWithKeyFile(dir))
        {
            Assert.False(vault.IsPassphraseMode);
            Assert.False(VaultStore.IsPassphraseProtected(dir));

            if (!OperatingSystem.IsWindows())
            {
                var keyMode = File.GetUnixFileMode(vault.KeyFilePath);
                var vaultMode = File.GetUnixFileMode(vault.VaultFilePath);
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, keyMode);
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, vaultMode);
            }

            var meta = vault.SetSecret(
                name: "service-api",
                value: "secret-v1-alpha",
                description: "Internal API token",
                scopes: ["shared", "t3"],
                allowedHosts: ["api.example.internal"],
                allowRawRead: false,
                envVarName: "SERVICE_API_KEY",
                tags: ["ops"]);

            Assert.Equal(0, meta.RotationCount);
            Assert.Equal(["shared", "t3"], meta.Scopes);

            var rotated = vault.RotateSecret("service-api", "secret-v2-beta");
            Assert.Equal(1, rotated.RotationCount);
            Assert.Equal("secret-v2-beta", vault.GetSecret("service-api")!.Value);

            vault.SetSecret("hermes-only", "hermes-secret-val", scopes: ["hermes"]);
            Assert.Equal(2, vault.Count);

            var t3Visible = vault.ListMetadataForScopes(["t3"]);
            Assert.Single(t3Visible);
            Assert.Equal("service-api", t3Visible[0].Name);
        }

        // Reopen and verify persistence
        using (var reopened = VaultStore.OpenWithKeyFile(dir))
        {
            Assert.Equal(2, reopened.Count);
            Assert.Equal("secret-v2-beta", reopened.GetSecret("service-api")!.Value);
            Assert.Equal(1, reopened.GetMetadata("service-api")!.RotationCount);
            Assert.True(reopened.RemoveSecret("hermes-only"));
            Assert.Equal(1, reopened.Count);
        }

        // Tamper a single byte in vault.enc and confirm decryption fails
        var vaultPath = Path.Combine(dir, VaultStore.DefaultVaultFileName);
        var rawBytes = File.ReadAllBytes(vaultPath);
        rawBytes[^1] ^= 0x80;
        File.WriteAllBytes(vaultPath, rawBytes);

        Assert.ThrowsAny<CryptographicException>(() => VaultStore.OpenWithKeyFile(dir));
    }

    [Fact]
    public void VaultStore_PassphraseMode_RoundTripAndWrongPassphraseRejected()
    {
        var dir = SubDir("vault-passphrase");
        using (var vault = VaultStore.InitializeWithPassphrase(dir, "ultra-strong-passphrase-2026"))
        {
            Assert.True(vault.IsPassphraseMode);
            Assert.True(VaultStore.IsPassphraseProtected(dir));
            Assert.False(File.Exists(vault.KeyFilePath));

            vault.SetSecret("db-password", "pg_secret_42", scopes: ["shared"]);
        }

        Assert.ThrowsAny<CryptographicException>(() =>
            VaultStore.OpenWithPassphrase(dir, "wrong-passphrase"));

        using var reopened = VaultStore.OpenWithPassphrase(dir, "ultra-strong-passphrase-2026");
        Assert.Equal("pg_secret_42", reopened.GetSecret("db-password")!.Value);
    }

    [Fact]
    public async Task VaultStore_IsThreadSafeUnderConcurrentWritesAndReads()
    {
        var dir = SubDir("vault-concurrent");
        using var vault = VaultStore.InitializeWithKeyFile(dir);

        var tasks = Enumerable.Range(0, 16).Select(i => Task.Run(() =>
        {
            vault.SetSecret($"secret-{i:D2}", $"val-{i:D2}-abcdef", scopes: ["shared"]);
            _ = vault.ListMetadata();
            _ = vault.GetSecret($"secret-{i:D2}");
        }));

        await Task.WhenAll(tasks);
        Assert.Equal(16, vault.Count);
    }

    // -------------------------------------------------------------------------
    // 4. PolicyEngine
    // -------------------------------------------------------------------------

    [Fact]
    public void PolicyEngine_TokensScopesCapabilitiesRevocationAndRateLimit()
    {
        var dir = SubDir("policy");
        var engine = PolicyEngine.LoadOrCreate(dir);

        var (t3Profile, t3Token) = engine.CreateProfile(
            name: "t3",
            scopes: ["shared", "t3"],
            allowHttp: true,
            allowExec: false,
            allowRawRead: false,
            maxRequestsPerMinute: 3);

        var (hermesProfile, hermesToken) = engine.CreateProfile(
            name: "hermes",
            scopes: ["hermes"],
            allowHttp: true,
            allowExec: true,
            allowRawRead: true,
            maxRequestsPerMinute: 10);

        // Constant-time authentication
        Assert.Equal("t3", engine.AuthenticateToken(t3Token)?.Name);
        Assert.Equal("hermes", engine.AuthenticateToken(hermesToken)?.Name);
        Assert.Null(engine.AuthenticateToken("hsp_invalid_token"));

        var sharedSecret = new SecretMetadata("shared-api", "", ["shared"], ["api.example.internal"], false, null, [], DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0);
        var hermesRawSecret = new SecretMetadata("hermes-key", "", ["hermes"], [], true, null, [], DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, 0);

        // Scope isolation & capability checks
        Assert.Equal(AuditDecision.Allow, engine.AuthorizeSecretAccess(t3Profile, sharedSecret, "http"));
        Assert.Equal(AuditDecision.DenyPolicy, engine.AuthorizeSecretAccess(t3Profile, sharedSecret, "exec"));
        Assert.Equal(AuditDecision.DenyPolicy, engine.AuthorizeSecretAccess(t3Profile, sharedSecret, "get"));
        Assert.Equal(AuditDecision.DenyScope, engine.AuthorizeSecretAccess(t3Profile, hermesRawSecret, "get"));
        Assert.Equal(AuditDecision.Allow, engine.AuthorizeSecretAccess(hermesProfile, hermesRawSecret, "get"));
        Assert.Equal(AuditDecision.Allow, engine.AuthorizeSecretAccess(hermesProfile, hermesRawSecret, "exec"));

        // Sliding-window rate limit (max 3 per 60s)
        var t0 = new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);
        Assert.True(engine.TryConsumeRateLimit(t3Profile, t0));
        Assert.True(engine.TryConsumeRateLimit(t3Profile, t0.AddSeconds(10)));
        Assert.True(engine.TryConsumeRateLimit(t3Profile, t0.AddSeconds(20)));
        Assert.False(engine.TryConsumeRateLimit(t3Profile, t0.AddSeconds(30)));
        // Once t0 falls out of the 60s window, request succeeds again
        Assert.True(engine.TryConsumeRateLimit(t3Profile, t0.AddSeconds(61)));

        // Revocation invalidates token immediately
        Assert.True(engine.RevokeProfile("t3"));
        Assert.Null(engine.AuthenticateToken(t3Token));

        // Reload from persisted 0600 policy.json
        var reloaded = PolicyEngine.LoadOrCreate(dir);
        Assert.Null(reloaded.AuthenticateToken(t3Token));
        Assert.Equal("hermes", reloaded.AuthenticateToken(hermesToken)?.Name);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(engine.PolicyFilePath));
        }
    }

    // -------------------------------------------------------------------------
    // 5. HostPolicy
    // -------------------------------------------------------------------------

    [Fact]
    public async Task HostPolicy_EnforcesExactWildcardPortSchemeCredentialsAndSsrf()
    {
        static Task<IPAddress[]> PublicDns(string _, CancellationToken __) =>
            Task.FromResult(new[] { IPAddress.Parse("198.51.100.10") });

        // Exact host & host:port & wildcard subdomain
        var okExact = await HostPolicy.ValidateAsync("https://api.example.internal/v1/items", ["api.example.internal"], PublicDns);
        Assert.True(okExact.IsAllowed);
        Assert.Equal("api.example.internal", okExact.NormalizedHost);
        Assert.Equal(["198.51.100.10"], okExact.ResolvedIps);

        var okPort = await HostPolicy.ValidateAsync("https://api.example.internal:8443/v1", ["api.example.internal:8443"], PublicDns);
        Assert.True(okPort.IsAllowed);

        var badPort = await HostPolicy.ValidateAsync("https://api.example.internal:9443/v1", ["api.example.internal:8443"], PublicDns);
        Assert.False(badPort.IsAllowed);

        var okWildcard = await HostPolicy.ValidateAsync("https://svc.sub.example.internal/hook", ["*.example.internal"], PublicDns);
        Assert.True(okWildcard.IsAllowed);

        var badWildcardBare = await HostPolicy.ValidateAsync("https://example.internal/hook", ["*.example.internal"], PublicDns);
        Assert.False(badWildcardBare.IsAllowed);

        var badWildcardSuffix = await HostPolicy.ValidateAsync("https://evil-example.internal/hook", ["*.example.internal"], PublicDns);
        Assert.False(badWildcardSuffix.IsAllowed);

        // Overly broad wildcard rejected
        var broadWildcard = await HostPolicy.ValidateAsync("https://evil.com/", ["*.com", "*"], PublicDns);
        Assert.False(broadWildcard.IsAllowed);

        // Empty allowed_hosts -> default deny
        var emptyHosts = await HostPolicy.ValidateAsync("https://api.example.internal/", [], PublicDns);
        Assert.False(emptyHosts.IsAllowed);

        // Non-http(s) scheme rejected
        var fileScheme = await HostPolicy.ValidateAsync("file:///etc/passwd", ["api.example.internal"], PublicDns);
        Assert.False(fileScheme.IsAllowed);

        // Embedded credentials rejected
        var embeddedCreds = await HostPolicy.ValidateAsync("https://user:pass@api.example.internal/", ["api.example.internal"], PublicDns);
        Assert.False(embeddedCreds.IsAllowed);

        // SSRF defense: DNS resolving to loopback, cloud metadata, IPv6 link-local, or IPv4-mapped metadata blocked!
        string[] dangerousIps = ["127.0.0.1", "169.254.169.254", "::1", "fe80::1", "::ffff:169.254.169.254", "0.0.0.0"];
        foreach (var badIp in dangerousIps)
        {
            var res = await HostPolicy.ValidateAsync(
                "https://api.example.internal/metadata",
                ["api.example.internal"],
                (_, _) => Task.FromResult(new[] { IPAddress.Parse("198.51.100.10"), IPAddress.Parse(badIp) }));
            Assert.False(res.IsAllowed, $"Expected SSRF IP {badIp} to be blocked.");
        }

        // Explicitly allowlisted literal loopback IP IS permitted (for local services / test fixtures)
        var explicitLoopback = await HostPolicy.ValidateAsync("http://127.0.0.1:8080/health", ["127.0.0.1:8080"]);
        Assert.True(explicitLoopback.IsAllowed);

        // Handlers disable redirects
        using var handler = HostPolicy.CreatePinnedHttpHandler(okExact);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);

        // Loopback check helper
        Assert.True(HostPolicy.IsLoopbackHost("127.0.0.1"));
        Assert.True(HostPolicy.IsLoopbackHost("::1"));
        Assert.True(HostPolicy.IsLoopbackHost("localhost"));
        Assert.False(HostPolicy.IsLoopbackHost("0.0.0.0"));
        Assert.False(HostPolicy.IsLoopbackHost("198.51.100.10"));
    }

    // -------------------------------------------------------------------------
    // 6. SecretRedactor
    // -------------------------------------------------------------------------

    [Fact]
    public void SecretRedactor_ScrubsRawUrlBase64AndJsonEscapedVariantsWithExactCount()
    {
        var secret = "s3cr3t/tok+val=\"hi\"";
        var raw = secret;
        var urlEnc = Uri.EscapeDataString(secret);
        var urlEncLower = urlEnc.Replace("%2F", "%2f").Replace("%2B", "%2b").Replace("%3D", "%3d").Replace("%22", "%22");
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(secret));
        var jsonEsc = JsonEncodedText.Encode(secret).ToString();

        var redactor = new SecretRedactor([secret, "abc"]); // "abc" < 4 chars must be ignored
        var payload = $"raw={raw} url={urlEnc} low={urlEncLower} b64={b64} json={jsonEsc} short=abc";

        var result = redactor.Redact(payload);

        Assert.Equal(5, result.RedactionsCount);
        Assert.DoesNotContain(raw, result.RedactedText, StringComparison.Ordinal);
        Assert.DoesNotContain(urlEnc, result.RedactedText, StringComparison.Ordinal);
        Assert.DoesNotContain(urlEncLower, result.RedactedText, StringComparison.Ordinal);
        Assert.DoesNotContain(b64, result.RedactedText, StringComparison.Ordinal);
        Assert.DoesNotContain(jsonEsc, result.RedactedText, StringComparison.Ordinal);
        Assert.Contains("short=abc", result.RedactedText, StringComparison.Ordinal);
    }

    // -------------------------------------------------------------------------
    // 7. AgenticAuditLog
    // -------------------------------------------------------------------------

    [Fact]
    public void AgenticAuditLog_HashChainVerificationTamperDetectionSummaryAndSafeCsv()
    {
        var dir = SubDir("audit");
        var log = AgenticAuditLog.OpenInDirectory(dir);

        var t0 = new DateTimeOffset(2026, 12, 29, 12, 0, 0, TimeSpan.Zero);
        log.Append("t3", "http", AuditDecision.Allow, "api-token", "api.example.internal", redactionsCount: 2, durationMs: 40, note: "ok", timestamp: t0);
        log.Append("t3", "http", AuditDecision.DenyHost, "api-token", "evil.example.com", durationMs: 5, note: "=CMD('calc')", timestamp: t0.AddSeconds(5));
        log.Append("t3", "http", AuditDecision.DenyHost, "api-token", "evil2.example.com", durationMs: 4, note: "+SUM(A1:A2)", timestamp: t0.AddSeconds(10));
        log.Append("t3", "http", AuditDecision.DenyHost, "api-token", "evil3.example.com", durationMs: 3, note: "@evil", timestamp: t0.AddSeconds(15));
        log.Append("hermes", "get", AuditDecision.DenyScope, "t3-only", null, durationMs: 2, note: "-2+3", timestamp: t0.AddSeconds(20));

        var valid = log.VerifyChain();
        Assert.True(valid.IsValid);
        Assert.Equal(5, valid.TotalEvents);
        Assert.Null(valid.FirstBrokenSeq);

        // Query filtering
        var t3Denied = log.Query(new AuditQueryFilter(AgentProfile: "t3", Decision: AuditDecision.DenyHost));
        Assert.Equal(3, t3Denied.Count);

        // Agentic summary + anomaly detection
        var summary = log.BuildAgenticSummary();
        Assert.True(summary.ChainValid);
        Assert.Equal(5, summary.TotalEvents);
        Assert.Equal(1, summary.TotalAllowed);
        Assert.Equal(4, summary.TotalDenied);
        Assert.Equal(2, summary.TotalRedactions);
        Assert.Contains(summary.Anomalies, a => a.Code == "HOST_EXFIL_BURST" && a.AgentProfile == "t3");

        // CSV formula injection protection
        var csv = log.ExportCsv();
        Assert.Contains("'=CMD('calc')", csv, StringComparison.Ordinal);
        Assert.Contains("'+SUM(A1:A2)", csv, StringComparison.Ordinal);
        Assert.Contains("'@evil", csv, StringComparison.Ordinal);
        Assert.Contains("'-2+3", csv, StringComparison.Ordinal);

        // JSON export parses cleanly
        var exportedJson = log.ExportJson();
        var parsedEvents = JsonSerializer.Deserialize<AuditEvent[]>(exportedJson, HaspJson.Indented);
        Assert.NotNull(parsedEvents);
        Assert.Equal(5, parsedEvents!.Length);

        // Tamper test 1: modify line 3 (seq 3)
        var originalLines = File.ReadAllLines(log.AuditFilePath);
        var modifiedLines = (string[])originalLines.Clone();
        modifiedLines[2] = modifiedLines[2].Replace("evil2.example.com", "innocent.example.com", StringComparison.Ordinal);
        File.WriteAllLines(log.AuditFilePath, modifiedLines);

        var tamperMod = log.VerifyChain();
        Assert.False(tamperMod.IsValid);
        Assert.Equal(3, tamperMod.FirstBrokenSeq);

        // Tamper test 2: delete line 2 (seq 2)
        var deletedLines = originalLines.Where((_, idx) => idx != 1).ToArray();
        File.WriteAllLines(log.AuditFilePath, deletedLines);

        var tamperDel = log.VerifyChain();
        Assert.False(tamperDel.IsValid);
        Assert.Equal(2, tamperDel.FirstBrokenSeq);

        // Tamper test 3: swap line 2 and line 3
        var swappedLines = (string[])originalLines.Clone();
        (swappedLines[1], swappedLines[2]) = (swappedLines[2], swappedLines[1]);
        File.WriteAllLines(log.AuditFilePath, swappedLines);

        var tamperSwap = log.VerifyChain();
        Assert.False(tamperSwap.IsValid);
        Assert.Equal(2, tamperSwap.FirstBrokenSeq);
    }

    // -------------------------------------------------------------------------
    // 8. VaultExporter
    // -------------------------------------------------------------------------

    [Fact]
    public void VaultExporter_EncryptedRoundTripWrongPassphraseAndSafeDefaultPlaintextRefusal()
    {
        var srcDir = SubDir("export-src");
        var dstDir = SubDir("export-dst");

        using var srcVault = VaultStore.InitializeWithKeyFile(srcDir);
        srcVault.SetSecret("shared-token", "tok_shared_12345", description: "Shared API", scopes: ["shared"], allowedHosts: ["api.example.internal"], envVarName: "SHARED_TOKEN");
        srcVault.SetSecret("hermes-secret", "tok_hermes_99999", description: "Hermes only", scopes: ["hermes"]);

        // Safe JSON metadata export by default (ZERO secret values)
        var metaJson = VaultExporter.ExportJson(srcVault);
        Assert.Contains("shared-token", metaJson, StringComparison.Ordinal);
        Assert.DoesNotContain("tok_shared_12345", metaJson, StringComparison.Ordinal);
        Assert.DoesNotContain("tok_hermes_99999", metaJson, StringComparison.Ordinal);

        // Plaintext .env export refused by default
        Assert.Throws<InvalidOperationException>(() => VaultExporter.ExportDotEnv(srcVault));

        // Explicit opt-in .env export works
        var dotEnv = VaultExporter.ExportDotEnv(srcVault, includeValues: true, scopeFilter: "shared");
        Assert.Contains("SHARED_TOKEN=\"tok_shared_12345\"", dotEnv, StringComparison.Ordinal);
        Assert.DoesNotContain("tok_hermes_99999", dotEnv, StringComparison.Ordinal);

        // Encrypted .hasp.enc export + import roundtrip
        var exportFile = Path.Combine(_tempDir, "backup.hasp.enc");
        VaultExporter.ExportEncryptedToFile(srcVault, exportFile, "backup-passphrase-2026", scopeFilter: "shared");

        var bundleText = File.ReadAllText(exportFile);
        Assert.DoesNotContain("tok_shared_12345", bundleText, StringComparison.Ordinal);

        using var dstVault = VaultStore.InitializeWithKeyFile(dstDir);
        Assert.ThrowsAny<CryptographicException>(() =>
            VaultExporter.ImportEncryptedFromFile(dstVault, exportFile, "wrong-backup-passphrase"));

        var importRes = VaultExporter.ImportEncryptedFromFile(dstVault, exportFile, "backup-passphrase-2026");
        Assert.Equal(1, importRes.ImportedCount);
        Assert.Equal(0, importRes.SkippedCount);
        Assert.Equal("tok_shared_12345", dstVault.GetSecret("shared-token")!.Value);
        Assert.Null(dstVault.GetSecret("hermes-secret"));

        // Second import without overwrite skips existing
        var secondImport = VaultExporter.ImportEncryptedFromFile(dstVault, exportFile, "backup-passphrase-2026", overwriteExisting: false);
        Assert.Equal(0, secondImport.ImportedCount);
        Assert.Equal(1, secondImport.SkippedCount);

        // Tampering bundle envelope field fails authentication
        var tamperedBundle = bundleText.Replace("600000", "600001", StringComparison.Ordinal);
        Assert.ThrowsAny<CryptographicException>(() =>
            VaultExporter.ImportEncrypted(dstVault, Encoding.UTF8.GetBytes(tamperedBundle), "backup-passphrase-2026"));
    }
}
