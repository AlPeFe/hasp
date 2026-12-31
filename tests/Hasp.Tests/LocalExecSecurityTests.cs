using System.Text;
using System.Text.Json;
using Hasp.Cli;
using Hasp.Core;
using Hasp.Daemon;
using Hasp.Web;
using Xunit;

namespace Hasp.Tests;

public sealed class LocalExecSecurityTests : IDisposable
{
    private readonly string _rootDir;

    public LocalExecSecurityTests()
    {
        _rootDir = Path.Combine(Path.GetTempPath(), $"hasp-localexec-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_rootDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_rootDir))
            {
                Directory.Delete(_rootDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private string SubDir(string name)
    {
        var p = Path.Combine(_rootDir, name);
        Directory.CreateDirectory(p);
        return p;
    }

    [Fact]
    public async Task LocalExecLease_EnforcesProfileSecretScopeAndShellBlocking()
    {
        var dir = SubDir("policy");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var broker = new BrokerService(vault, policy, audit);

        vault.SetSecret("sql_pwd", "SqlSuperSecret!2026", scopes: ["office"], allowLocalExec: true, envVarName: "SQLCMDPASSWORD");
        vault.SetSecret("http_only", "HttpOnlySecret!2026", scopes: ["office"], allowLocalExec: false);
        vault.SetSecret("prod_only", "ProdOnlySecret!2026", scopes: ["prod"], allowLocalExec: true);

        var (_, noLocalToken) = policy.CreateProfile("no-local", ["office"], allowLocalExec: false);
        var (_, officeToken) = policy.CreateProfile("office-pc", ["office"], allowLocalExec: true, allowRawRead: false);
        var (_, strictToken) = policy.CreateProfile("strict-pc", ["office"], allowLocalExec: true, allowedExecCommands: ["python3"]);

        // 1. Profile without allowLocalExec is denied.
        var deniedProfile = await broker.LocalExecLeaseAsync(
            noLocalToken,
            new BrokerLocalExecLeaseRequest("python3", Secrets: ["sql_pwd"]));
        Assert.False(deniedProfile.Ok);
        Assert.Equal(AuditDecision.DenyPolicy, deniedProfile.Decision);

        // 2. Shell interpreters and env dumpers are blocked by default when allowedExecCommands is empty.
        foreach (var blockedCmd in new[] { "sh", "/bin/bash", "env", "printenv", "powershell" })
        {
            var shellDenied = await broker.LocalExecLeaseAsync(
                officeToken,
                new BrokerLocalExecLeaseRequest(blockedCmd, Secrets: ["sql_pwd"]));
            Assert.False(shellDenied.Ok);
            Assert.Equal(AuditDecision.DenyPolicy, shellDenied.Decision);
        }

        // 3. Explicit binary allowlist is strictly enforced.
        var notAllowlisted = await broker.LocalExecLeaseAsync(
            strictToken,
            new BrokerLocalExecLeaseRequest("ssh", Secrets: ["sql_pwd"]));
        Assert.False(notAllowlisted.Ok);
        Assert.Equal(AuditDecision.DenyPolicy, notAllowlisted.Decision);

        // 4. Secret without allowLocalExec=true is denied.
        var deniedSecret = await broker.LocalExecLeaseAsync(
            officeToken,
            new BrokerLocalExecLeaseRequest("python3", Secrets: ["http_only"]));
        Assert.False(deniedSecret.Ok);
        Assert.Equal(AuditDecision.DenyPolicy, deniedSecret.Decision);

        // 5. Out-of-scope secret returns DenyScope (never DenyPolicy).
        var deniedScope = await broker.LocalExecLeaseAsync(
            officeToken,
            new BrokerLocalExecLeaseRequest("python3", Secrets: ["prod_only"]));
        Assert.False(deniedScope.Ok);
        Assert.Equal(AuditDecision.DenyScope, deniedScope.Decision);

        // 6. hasp_get remains DENIED on a secret that allows local_exec when allowRawRead=false.
        var rawDenied = await broker.GetAsync(officeToken, new BrokerGetRequest("sql_pwd"));
        Assert.False(rawDenied.Ok);
        Assert.Equal(AuditDecision.DenyPolicy, rawDenied.Decision);

        // 7. Valid lease succeeds with allowRawRead=false.
        var okLease = await broker.LocalExecLeaseAsync(
            strictToken,
            new BrokerLocalExecLeaseRequest("python3", Secrets: ["sql_pwd"]));
        Assert.True(okLease.Ok);
        Assert.Single(okLease.Value!.EnvSecrets);
        Assert.Equal("SQLCMDPASSWORD", okLease.Value.EnvSecrets[0].EnvVarName);
        Assert.Equal("SqlSuperSecret!2026", okLease.Value.EnvSecrets[0].Value);
    }

    [Fact]
    public async Task LocalExecLease_RespectsOptionalHumanApproval()
    {
        var dir = SubDir("approval");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var approvals = new ApprovalCoordinator();
        var broker = new BrokerService(vault, policy, audit, approvals: approvals);

        var syntheticSshKey = string.Concat("-----BEGIN ", "OPENSSH PRIVATE KEY-----\nSECRETKEYBODY\n-----END ", "OPENSSH PRIVATE KEY-----");
        vault.SetSecret("ssh_key", syntheticSshKey,
            scopes: ["infra"], allowLocalExec: true, requireApproval: true, envVarName: "HOMELAB_SSH_KEY");
        vault.SetSecret("sql_user", "db_reader",
            scopes: ["infra"], allowLocalExec: true, requireApproval: false, envVarName: "SQLCMDUSER");

        var (_, token) = policy.CreateProfile("office", ["infra"], allowLocalExec: true, allowedExecCommands: ["ssh", "sqlcmd"]);

        // Non-approval secret succeeds immediately without waiting.
        var immediate = await broker.LocalExecLeaseAsync(
            token,
            new BrokerLocalExecLeaseRequest("sqlcmd", Secrets: ["sql_user"]));
        Assert.True(immediate.Ok);

        // Approval-gated secret pauses until human approves.
        var pendingTask = broker.LocalExecLeaseAsync(
            token,
            new BrokerLocalExecLeaseRequest("ssh", FileSecrets: ["ssh_key"], Reason: "Check docker ps"));

        ApprovalRequestView? pending = null;
        for (var i = 0; i < 40 && pending is null; i++)
        {
            await Task.Delay(25);
            pending = approvals.List(pendingOnly: true).FirstOrDefault();
        }

        Assert.NotNull(pending);
        Assert.Equal("local_exec", pending!.Action);
        Assert.False(pending.IsRawRead);
        Assert.Contains("Check docker ps", pending.Reason);

        approvals.Decide(pending.Id, approve: true, decidedBy: "web-admin");
        var approved = await pendingTask;
        Assert.True(approved.Ok);
        Assert.Single(approved.Value!.FileSecrets);
        Assert.Equal("HOMELAB_SSH_KEY_FILE", approved.Value.FileSecrets[0].EnvVarName);
    }

    [Fact]
    public async Task McpHasLocalExec_RemoteBroker_InjectsEnvAndEphemeralRamFile_RedactsOutput_AndCleansUp()
    {
        var dir = SubDir("e2e");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var broker = new BrokerService(vault, policy, audit);

        const string sqlSecret = "OfficeSqlPass_99887766";
        var pemKey = string.Concat("-----BEGIN ", "OPENSSH PRIVATE KEY-----\nPRIVATE_KEY_PAYLOAD_ABC123\n-----END ", "OPENSSH PRIVATE KEY-----");

        vault.SetSecret("office_sql_pwd", sqlSecret, scopes: ["office"], allowLocalExec: true, envVarName: "SQLCMDPASSWORD");
        vault.SetSecret("homelab_ssh_key", pemKey, scopes: ["office"], allowLocalExec: true, envVarName: "HOMELAB_SSH_KEY");

        var (_, agentToken) = policy.CreateProfile("office-agent", ["office"], allowLocalExec: true, allowRawRead: false, allowedExecCommands: ["python3"]);

        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: "hsp_admin_testtoken",
                EnableRemoteBroker: true,
                BrokerDispatcher: broker));

        using var remoteClient = new RemoteBrokerClient(web.BaseUrl);
        var mcp = new McpStdioServer(remoteClient, agentToken);

        // 1. Raw {{secret:...}} placeholder in args is rejected before running anything.
        var badReqJson = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 1,
            method = "tools/call",
            @params = new
            {
                name = "hasp_local_exec",
                arguments = new
                {
                    command = "python3",
                    args = new[] { "-c", "print('{{secret:office_sql_pwd}}')" },
                    secrets = new[] { "office_sql_pwd" }
                }
            }
        });

        // 2. Valid blind local execution with both env secret + ephemeral 0600 file secret.
        // Script checks: env var received, file exists with mode 0600 + trailing newline, prints file path and leaks secret intentionally to verify redaction.
        const string pyScript =
            "import os, stat, sys, base64; " +
            "p = sys.argv[1]; " +
            "st = os.stat(p); " +
            "mode = oct(stat.S_IMODE(st.st_mode)); " +
            "content = open(p, 'r').read(); " +
            "pwd = os.environ.get('SQLCMDPASSWORD', ''); " +
            "print(f'PATH={p}'); " +
            "print(f'MODE={mode}'); " +
            "print(f'HAS_NL={content.endswith(chr(10))}'); " +
            "print(f'LEN_OK={len(pwd)==22}'); " +
            "print(f'LEAK_RAW={pwd}'); " +
            "print(f'LEAK_B64={base64.b64encode(pwd.encode()).decode()}'); " +
            "print(f'LEAK_KEY={content.strip()}'); " +
            "print(f'HASP_TOKEN_STRIPPED={\"HASP_TOKEN\" not in os.environ}')";

        var goodReqJson = JsonSerializer.Serialize(new
        {
            jsonrpc = "2.0",
            id = 2,
            method = "tools/call",
            @params = new
            {
                name = "hasp_local_exec",
                arguments = new
                {
                    command = "python3",
                    args = new[] { "-c", pyScript, "{{file:homelab_ssh_key}}" },
                    secrets = new[] { "office_sql_pwd" },
                    fileSecrets = new[] { "homelab_ssh_key" }
                }
            }
        });

        var inputBytes = Encoding.UTF8.GetBytes(badReqJson + "\n" + goodReqJson + "\n");
        using var input = new MemoryStream(inputBytes);
        using var output = new MemoryStream();

        await mcp.RunAsync(input, output);

        var lines = Encoding.UTF8.GetString(output.ToArray())
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);

        // First call rejected with JSON-RPC invalid params (-32602).
        using var doc1 = JsonDocument.Parse(lines[0]);
        Assert.True(doc1.RootElement.TryGetProperty("error", out var err1));
        Assert.Equal(-32602, err1.GetProperty("code").GetInt32());

        // Second call succeeded blindly with full redaction and cleanup.
        using var doc2 = JsonDocument.Parse(lines[1]);
        var toolResult = doc2.RootElement.GetProperty("result");
        Assert.False(toolResult.GetProperty("isError").GetBoolean());

        var text = toolResult.GetProperty("content")[0].GetProperty("text").GetString()!;
        Assert.DoesNotContain(sqlSecret, text, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(sqlSecret)), text, StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE_KEY_PAYLOAD_ABC123", text, StringComparison.Ordinal);

        var execResp = JsonSerializer.Deserialize<BrokerExecResponse>(text, HaspJson.Compact)!;
        Assert.Equal(0, execResp.ExitCode);
        Assert.True(execResp.Redactions >= 3);
        Assert.Contains("MODE=0o600", execResp.Stdout);
        Assert.Contains("HAS_NL=True", execResp.Stdout);
        Assert.Contains("LEN_OK=True", execResp.Stdout);
        Assert.Contains("HASP_TOKEN_STRIPPED=True", execResp.Stdout);
        Assert.Contains("[REDACTED]", execResp.Stdout);

        // Verify ephemeral RAM file and its directory were deleted after process exit.
        var pathLine = execResp.Stdout.Split('\n').First(l => l.StartsWith("PATH=", StringComparison.Ordinal));
        var ephemeralPath = pathLine["PATH=".Length..].Trim();
        Assert.False(File.Exists(ephemeralPath));
        Assert.False(Directory.Exists(Path.GetDirectoryName(ephemeralPath)!));
    }

    [Fact]
    public void SecretRedactor_RedactsIndividualBodyLinesOfMultilineKeys()
    {
        var bodyLine1 = "b3BlbnNzaC1rZXktdjEAAAAACm5vbmUtbGluZTE=";
        var bodyLine2 = "AAAAB3NzaC1lZDI1NTE5AAAAIMockSecretLine2";
        var pem = string.Concat("-----BEGIN ", "OPENSSH PRIVATE KEY-----\n", bodyLine1, "\n", bodyLine2, "\n-----END ", "OPENSSH PRIVATE KEY-----");

        var redactor = new SecretRedactor([pem]);
        var partial = redactor.Redact($"partial leak: {bodyLine2} end");

        Assert.DoesNotContain(bodyLine2, partial.RedactedText, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", partial.RedactedText);
        Assert.True(partial.RedactionsCount >= 1);
    }

    [Fact]
    public async Task WebHost_BrokerRpcRateLimitsBruteForce_AndPatchUpdatesPolicyWithoutTouchingValue()
    {
        var dir = SubDir("web-hardening");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var broker = new BrokerService(vault, policy, audit);

        vault.SetSecret("homelab_ssh_key", "super-secret-value-stays-intact", scopes: ["infra"], requireApproval: true, allowLocalExec: false);

        const string adminToken = "hsp_admin_patch_test_token";
        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: adminToken,
                EnableRemoteBroker: true,
                BrokerDispatcher: broker));

        using var http = new HttpClient { BaseAddress = new Uri(web.BaseUrl) };

        // 1. PATCH /api/secrets/{name} updates policy without modifying stored secret value.
        using (var patchReq = new HttpRequestMessage(HttpMethod.Patch, "/api/secrets/homelab_ssh_key"))
        {
            patchReq.Headers.Add("Authorization", $"Bearer {adminToken}");
            patchReq.Headers.Add("X-Hasp-Request", "1");
            patchReq.Content = new StringContent(
                """{"allowLocalExec":true,"requireApproval":false,"description":"Updated desc"}""",
                Encoding.UTF8,
                "application/json");
            using var patchResp = await http.SendAsync(patchReq);
            Assert.Equal(System.Net.HttpStatusCode.OK, patchResp.StatusCode);
            var body = await patchResp.Content.ReadAsStringAsync();
            Assert.DoesNotContain("super-secret-value-stays-intact", body, StringComparison.Ordinal);
            Assert.Contains("\"allowLocalExec\":true", body);
            Assert.Contains("\"requireApproval\":false", body);
        }

        // Underlying value is untouched.
        Assert.Equal("super-secret-value-stays-intact", vault.GetSecret("homelab_ssh_key")!.Value);

        // 2. Brute-force against /broker/rpc with invalid tokens triggers 429 per CF-Connecting-IP without locking out another IP.
        for (var i = 0; i < 20; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, "/broker/rpc");
            req.Headers.Add("Authorization", "Bearer hsp_invalid_bruteforce_token");
            req.Headers.Add("X-Hasp-Request", "1");
            req.Headers.Add("CF-Connecting-IP", "203.0.113.55");
            req.Content = new StringContent("""{"id":"1","method":"list"}""", Encoding.UTF8, "application/json");
            using var resp = await http.SendAsync(req);
            Assert.Equal(System.Net.HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        using (var blockedReq = new HttpRequestMessage(HttpMethod.Post, "/broker/rpc"))
        {
            blockedReq.Headers.Add("Authorization", "Bearer hsp_invalid_bruteforce_token");
            blockedReq.Headers.Add("X-Hasp-Request", "1");
            blockedReq.Headers.Add("CF-Connecting-IP", "203.0.113.55");
            blockedReq.Content = new StringContent("""{"id":"1","method":"list"}""", Encoding.UTF8, "application/json");
            using var blockedResp = await http.SendAsync(blockedReq);
            Assert.Equal(System.Net.HttpStatusCode.TooManyRequests, blockedResp.StatusCode);
        }

        // Different CF-Connecting-IP is NOT locked out by the attacker IP.
        using (var otherIpReq = new HttpRequestMessage(HttpMethod.Get, "/api/health"))
        {
            otherIpReq.Headers.Add("Authorization", $"Bearer {adminToken}");
            otherIpReq.Headers.Add("X-Hasp-Request", "1");
            otherIpReq.Headers.Add("CF-Connecting-IP", "198.51.100.9");
            using var otherResp = await http.SendAsync(otherIpReq);
            Assert.Equal(System.Net.HttpStatusCode.OK, otherResp.StatusCode);
        }
    }

    [Fact]
    public async Task WebHost_MasterPasswordLogin_SessionRevocation_AndStrictRateLimit()
    {
        var dir = SubDir("master-password");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var broker = new BrokerService(vault, policy, audit);

        policy.SetAdminPassword("Correct-Master-Pass-2026!");
        Assert.True(policy.HasAdminPassword());
        Assert.True(policy.VerifyAdminPassword("Correct-Master-Pass-2026!"));
        Assert.False(policy.VerifyAdminPassword("Wrong-Master-Pass-2026!"));

        // Ensure plaintext password is NEVER written to policy.json.
        var rawPolicyJson = File.ReadAllText(policy.PolicyFilePath);
        Assert.DoesNotContain("Correct-Master-Pass-2026!", rawPolicyJson, StringComparison.Ordinal);
        Assert.Contains("PBKDF2-SHA512", rawPolicyJson);

        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: null,
                AllowGeneratedAdminToken: false,
                EnableRemoteBroker: true,
                BrokerDispatcher: broker));

        using var http = new HttpClient { BaseAddress = new Uri(web.BaseUrl) };

        // 1. /auth/mode reports passwordEnabled=true and tokenAuthEnabled=false.
        var modeJson = await http.GetStringAsync("/auth/mode");
        Assert.Contains("\"passwordEnabled\":true", modeJson);
        Assert.Contains("\"tokenAuthEnabled\":false", modeJson);

        // 2. Wrong password returns 401 and triggers 429 after 5 failed attempts from same IP.
        for (var i = 0; i < 5; i++)
        {
            using var badLogin = new HttpRequestMessage(HttpMethod.Post, "/auth/login");
            badLogin.Headers.Add("X-Hasp-Request", "1");
            badLogin.Headers.Add("CF-Connecting-IP", "203.0.113.77");
            badLogin.Content = new StringContent("""{"password":"wrong-password-123"}""", Encoding.UTF8, "application/json");
            using var resp = await http.SendAsync(badLogin);
            Assert.Equal(System.Net.HttpStatusCode.Unauthorized, resp.StatusCode);
        }

        using (var throttled = new HttpRequestMessage(HttpMethod.Post, "/auth/login"))
        {
            throttled.Headers.Add("X-Hasp-Request", "1");
            throttled.Headers.Add("CF-Connecting-IP", "203.0.113.77");
            throttled.Content = new StringContent("""{"password":"Correct-Master-Pass-2026!"}""", Encoding.UTF8, "application/json");
            using var resp = await http.SendAsync(throttled);
            Assert.Equal(System.Net.HttpStatusCode.TooManyRequests, resp.StatusCode);
        }

        // 3. Valid master password from clean IP issues ephemeral hsp_sess_ token that accesses /api/health.
        string sessionToken;
        using (var goodLogin = new HttpRequestMessage(HttpMethod.Post, "/auth/login"))
        {
            goodLogin.Headers.Add("X-Hasp-Request", "1");
            goodLogin.Headers.Add("CF-Connecting-IP", "198.51.100.12");
            goodLogin.Content = new StringContent("""{"password":"Correct-Master-Pass-2026!"}""", Encoding.UTF8, "application/json");
            using var resp = await http.SendAsync(goodLogin);
            Assert.Equal(System.Net.HttpStatusCode.OK, resp.StatusCode);
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            sessionToken = doc.RootElement.GetProperty("token").GetString()!;
            Assert.StartsWith("hsp_sess_", sessionToken);
        }

        using (var healthReq = new HttpRequestMessage(HttpMethod.Get, "/api/health"))
        {
            healthReq.Headers.Add("Authorization", $"Bearer {sessionToken}");
            healthReq.Headers.Add("X-Hasp-Request", "1");
            using var resp = await http.SendAsync(healthReq);
            Assert.Equal(System.Net.HttpStatusCode.OK, resp.StatusCode);
        }

        // 4. Logout revokes session token immediately.
        using (var logoutReq = new HttpRequestMessage(HttpMethod.Post, "/auth/logout"))
        {
            logoutReq.Headers.Add("Authorization", $"Bearer {sessionToken}");
            logoutReq.Headers.Add("X-Hasp-Request", "1");
            using var resp = await http.SendAsync(logoutReq);
            Assert.Equal(System.Net.HttpStatusCode.OK, resp.StatusCode);
        }

        using (var afterLogout = new HttpRequestMessage(HttpMethod.Get, "/api/health"))
        {
            afterLogout.Headers.Add("Authorization", $"Bearer {sessionToken}");
            afterLogout.Headers.Add("X-Hasp-Request", "1");
            using var resp = await http.SendAsync(afterLogout);
            Assert.Equal(System.Net.HttpStatusCode.Unauthorized, resp.StatusCode);
        }
    }
}
