using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Hasp.Cli;
using Hasp.Core;
using Hasp.Daemon;
using Hasp.Web;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Hasp.Tests;

public sealed class V2FeatureAndSecurityTests : IDisposable
{
    private readonly string _rootDir;

    public V2FeatureAndSecurityTests()
    {
        _rootDir = Path.Combine(Path.GetTempPath(), $"hasp-v2-tests-{Guid.NewGuid():N}");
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

    // =========================================================================
    // 1. Bitwarden Free backend + local vault.enc side-by-side
    // =========================================================================

    [Fact]
    public async Task BitwardenAndLocalBackends_WorkSideBySide_WithoutDuplicatingPasswordsInVault()
    {
        const string bwSecretVal = "bw_live_token_SuperSecret_9988";
        const string localSecretVal = "local_vault_token_AbCdEf_1234";
        const string bwSessionVal = "bw-session-encrypted-in-vault";

        string[]? capturedBwArgs = null;
        IReadOnlyDictionary<string, string?>? capturedBwEnv = null;
        string? receivedAuth = null;

        await using var targetServer = await StartLoopbackHttpServerAsync(async ctx =>
        {
            receivedAuth = ctx.Request.Headers.Authorization.FirstOrDefault();
            ctx.Response.StatusCode = 200;
            // Echo back the secret to verify Bitwarden secrets are scrubbed too!
            await ctx.Response.WriteAsync($"echo={receivedAuth}");
        });

        var dir = SubDir("bw-side-by-side");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        vault.SetSystemSecret(BitwardenSecretResolver.SessionSystemSecretKey, bwSessionVal);

        // Store one local secret and one Bitwarden-linked secret
        vault.SetSecret("local_key", localSecretVal, scopes: ["shared"], allowedHosts: [targetServer.HostPort]);
        vault.SetSecret(
            "bw_github",
            value: "should-never-be-stored",
            scopes: ["shared"],
            allowedHosts: [targetServer.HostPort],
            backend: SecretBackend.Bitwarden,
            externalRef: "bw://GitHub API/fields.API_KEY");

        // Verify Bitwarden secret value is NOT duplicated in vault.enc
        var storedBwEntry = vault.GetSecret("bw_github");
        Assert.NotNull(storedBwEntry);
        Assert.Equal(SecretBackend.Bitwarden, storedBwEntry!.Backend);
        Assert.Equal(string.Empty, storedBwEntry.Value);
        Assert.Equal("bw://GitHub API/fields.API_KEY", storedBwEntry.ExternalRef);

        var bwResolver = new BitwardenSecretResolver(vault, runner: (args, env, _) =>
        {
            capturedBwArgs = args;
            capturedBwEnv = env;
            var itemJson = JsonSerializer.Serialize(new
            {
                id = "item-123",
                name = "GitHub API",
                type = 1,
                login = new { username = "octocat", password = "unused-login-pass" },
                fields = new[] { new { name = "API_KEY", value = bwSecretVal, type = 1 } }
            });
            return Task.FromResult((0, itemJson, ""));
        });

        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var (_, token) = policy.CreateProfile("t3", ["shared"], allowHttp: true);

        var broker = new BrokerService(vault, policy, audit, secretResolver: bwResolver);

        var res = await broker.HttpAsync(token, new BrokerHttpRequest(
            Method: "GET",
            Url: $"{targetServer.BaseUrl}/check",
            Headers: new Dictionary<string, string> { ["Authorization"] = "Bearer {{secret:bw_github}}" }));

        Assert.True(res.Ok);
        Assert.Equal($"Bearer {bwSecretVal}", receivedAuth);
        Assert.DoesNotContain(bwSecretVal, res.Value!.Body, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", res.Value.Body, StringComparison.Ordinal);
        Assert.True(res.Value.Redactions >= 1);

        // Verify BW_SESSION was passed via env, NEVER on CLI argv
        Assert.NotNull(capturedBwEnv);
        Assert.Equal(bwSessionVal, capturedBwEnv!["BW_SESSION"]);
        Assert.NotNull(capturedBwArgs);
        Assert.DoesNotContain(capturedBwArgs!, a => a.Contains(bwSessionVal, StringComparison.Ordinal));
    }

    // =========================================================================
    // 2. Method + Path Rules & Path-Parser Bypass Defense
    // =========================================================================

    [Theory]
    [InlineData("GET", "https://api.github.com/repos/acme/hasp/issues", true)]
    [InlineData("POST", "https://api.github.com/repos/acme/hasp/issues", true)]
    [InlineData("DELETE", "https://api.github.com/repos/acme/hasp/issues", false)]
    [InlineData("GET", "https://api.github.com/repos/other/secret/issues", false)]
    [InlineData("GET", "https://api.github.com/repos/acme/hasp/../other", false)]
    [InlineData("GET", "https://api.github.com/repos/acme%2Fhasp/issues", false)]
    [InlineData("GET", "https://api.github.com/repos/acme/hasp%252Fother", false)]
    [InlineData("GET", "https://api.github.com/repos/acme/hasp%5Cother", false)]
    [InlineData("GET", "https://api.github.com/repos/acme/hasp/%2e%2e/other", false)]
    public void HostPolicy_MethodAndPathValidation_BlocksUnauthorizedVerbsAndEncodings(
        string method, string url, bool expectedAllowed)
    {
        var (ok, reason) = HostPolicy.ValidateMethodAndPath(
            url,
            method,
            allowedMethods: ["GET", "POST"],
            allowedPaths: ["/repos/acme/hasp/**"]);

        Assert.Equal(expectedAllowed, ok);
        if (!expectedAllowed)
        {
            Assert.False(string.IsNullOrWhiteSpace(reason));
        }
    }

    // =========================================================================
    // 3. Human Approvals (ask blind & break-glass ask_raw) + Web API
    // =========================================================================

    [Fact]
    public async Task HumanApprovals_BlindAskAndBreakGlassRawRead_WorkViaWebApi()
    {
        const string prodSecret = "prod_secret_987654321";
        await using var targetServer = await StartLoopbackHttpServerAsync(async ctx =>
        {
            ctx.Response.StatusCode = 200;
            await ctx.Response.WriteAsync("deployed");
        });

        var dir = SubDir("approvals-e2e");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var approvals = new ApprovalCoordinator();
        var secretRequests = new SecretRequestCoordinator();

        vault.SetSecret(
            "prod_deploy",
            prodSecret,
            scopes: ["shared"],
            allowedHosts: [targetServer.HostPort],
            allowRawRead: false,
            allowedMethods: ["POST"],
            allowedPaths: ["/deploy/**"],
            requireApproval: true,
            allowApprovalRawRead: true);

        var (_, agentToken) = policy.CreateProfile("t3", ["shared"], allowHttp: true, allowExec: false, allowRawRead: false);
        var broker = new BrokerService(vault, policy, audit, approvals: approvals, secretRequests: secretRequests);

        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: "hsp_admin_approvals_test",
                BrokerDispatcher: broker,
                Approvals: approvals,
                SecretRequests: secretRequests));

        using var adminHttp = CreateAdminClient(web.BaseUrl, web.AdminToken);

        // 3a) Blind HTTP action with RequireApproval = true -> approve via Web API
        var httpTask = broker.HttpAsync(agentToken, new BrokerHttpRequest(
            Method: "POST",
            Url: $"{targetServer.BaseUrl}/deploy/v2",
            Headers: new Dictionary<string, string> { ["Authorization"] = "Bearer {{secret:prod_deploy}}" }));

        var pending = await WaitForPendingApprovalAsync(adminHttp);
        Assert.Equal("prod_deploy", pending.SecretName);
        Assert.False(pending.IsRawRead);

        using (var decideResp = await adminHttp.PostAsync(
            $"/api/approvals/{pending.Id}/decide",
            new StringContent("""{"approve":true}""", Encoding.UTF8, "application/json")))
        {
            Assert.Equal(HttpStatusCode.OK, decideResp.StatusCode);
        }

        var httpRes = await httpTask;
        Assert.True(httpRes.Ok);
        Assert.Equal("deployed", httpRes.Value!.Body);

        // 3b) Break-glass raw read (hasp_get) when profile.AllowRawRead=false & secret.AllowRawRead=false
        //     but secret.AllowApprovalRawRead=true -> approve once!
        var rawTask = broker.GetAsync(agentToken, new BrokerGetRequest("prod_deploy", Reason: "Need key for one-time setup"));
        var pendingRaw = await WaitForPendingApprovalAsync(adminHttp);
        Assert.True(pendingRaw.IsRawRead);
        Assert.Equal("Need key for one-time setup", pendingRaw.Reason);

        using (var decideRaw = await adminHttp.PostAsync(
            $"/api/approvals/{pendingRaw.Id}/decide",
            new StringContent("""{"approve":true}""", Encoding.UTF8, "application/json")))
        {
            Assert.Equal(HttpStatusCode.OK, decideRaw.StatusCode);
        }

        var rawRes = await rawTask;
        Assert.True(rawRes.Ok);
        Assert.Equal(prodSecret, rawRes.Value!.Value);

        // 3c) Deny raw read -> fails with approval_denied & DenyApproval
        var denyTask = broker.GetAsync(agentToken, new BrokerGetRequest("prod_deploy", Reason: "Suspicious request"));
        var pendingDeny = await WaitForPendingApprovalAsync(adminHttp);
        using (var decideDeny = await adminHttp.PostAsync(
            $"/api/approvals/{pendingDeny.Id}/decide",
            new StringContent("""{"approve":false}""", Encoding.UTF8, "application/json")))
        {
            Assert.Equal(HttpStatusCode.OK, decideDeny.StatusCode);
        }

        var denyRes = await denyTask;
        Assert.False(denyRes.Ok);
        Assert.Equal("approval_denied", denyRes.ErrorCode);
        Assert.Equal(AuditDecision.DenyApproval, denyRes.Decision);
    }

    // =========================================================================
    // 4. One-Time hasp_request_secret Flow (fnox MCP style)
    // =========================================================================

    [Fact]
    public async Task RequestSecretFlow_OneTimeBrowserSubmission_NeverExposesValueToAgent()
    {
        var dir = SubDir("request-secret-e2e");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var secretRequests = new SecretRequestCoordinator();

        var (_, agentToken) = policy.CreateProfile("claude", ["shared", "claude"], allowHttp: true);

        string? webUrl = null;
        var broker = new BrokerService(
            vault,
            policy,
            audit,
            secretRequests: secretRequests,
            baseUrlProvider: () => webUrl);

        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: "hsp_admin_req_test",
                BrokerDispatcher: broker,
                SecretRequests: secretRequests));
        webUrl = web.BaseUrl;

        // Agent requests missing secret
        var reqRes = broker.RequestSecret(agentToken, new BrokerRequestSecretRequest(
            Name: "stripe_test_key",
            Reason: "Run Stripe sandbox checkout test",
            AllowedHosts: ["api.stripe.com"],
            AllowedMethods: ["GET", "POST"],
            AllowedPaths: ["/v1/charges/**"]));

        Assert.True(reqRes.Ok);
        Assert.StartsWith($"{web.BaseUrl}/request/req_", reqRes.Value!.RequestUrl, StringComparison.Ordinal);

        using var browserHttp = new HttpClient { BaseAddress = new Uri(web.BaseUrl) };

        // Human opens metadata endpoint
        using (var getMeta = await browserHttp.GetAsync($"/request-api/{reqRes.Value.Token}"))
        {
            Assert.Equal(HttpStatusCode.OK, getMeta.StatusCode);
            var text = await getMeta.Content.ReadAsStringAsync();
            Assert.Contains("stripe_test_key", text, StringComparison.Ordinal);
            Assert.Contains("Run Stripe sandbox checkout test", text, StringComparison.Ordinal);
        }

        // Human submits value directly to Hasp (with CSRF header)
        using var submitReq = new HttpRequestMessage(HttpMethod.Post, $"/request-api/{reqRes.Value.Token}/submit")
        {
            Content = new StringContent(
                """{"backend":"Local","value":"sk_test_from_human_browser_5555","allowedHosts":["api.stripe.com"],"allowedMethods":["GET"],"allowedPaths":["/v1/charges/**"]}""",
                Encoding.UTF8,
                "application/json")
        };
        submitReq.Headers.Add("X-Hasp-Request", "1");
        using (var submitResp = await browserHttp.SendAsync(submitReq))
        {
            Assert.Equal(HttpStatusCode.OK, submitResp.StatusCode);
        }

        // Re-submitting the SAME one-time token MUST fail!
        using var replayReq = new HttpRequestMessage(HttpMethod.Post, $"/request-api/{reqRes.Value.Token}/submit")
        {
            Content = new StringContent("""{"backend":"Local","value":"overwritten_attack"}""", Encoding.UTF8, "application/json")
        };
        replayReq.Headers.Add("X-Hasp-Request", "1");
        using (var replayResp = await browserHttp.SendAsync(replayReq))
        {
            Assert.Equal(HttpStatusCode.BadRequest, replayResp.StatusCode);
        }

        // Secret is stored securely and visible in agent's hasp_list (metadata only)
        var listRes = broker.List(agentToken);
        Assert.True(listRes.Ok);
        Assert.Contains(listRes.Value!, s => s.Name == "stripe_test_key" && s.AllowedMethods!.Contains("GET"));
        Assert.Equal("sk_test_from_human_browser_5555", vault.GetSecret("stripe_test_key")!.Value);
    }

    // =========================================================================
    // 5. Remote HTTPS Broker + Cloudflare Access Headers + Reject Plaintext HTTP
    // =========================================================================

    [Fact]
    public async Task RemoteBrokerClient_EnforcesHttpsForRemote_AndWorksOverBrokerRpcEndpoint()
    {
        // Plaintext http:// to a non-loopback host MUST be rejected immediately
        Assert.Throws<InvalidOperationException>(() => new RemoteBrokerClient("http://hasp.example.com"));

        var dir = SubDir("remote-rpc-e2e");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);

        vault.SetSecret("remote_api", "remote_secret_val_42", scopes: ["shared"], allowedHosts: ["api.example.com"]);
        var (_, agentToken) = policy.CreateProfile("laptop-agent", ["shared"], allowHttp: true);

        var broker = new BrokerService(vault, policy, audit);
        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: "hsp_admin_remote_test",
                EnableRemoteBroker: true,
                BrokerDispatcher: broker));

        using var remoteClient = new RemoteBrokerClient(
            web.BaseUrl,
            cfAccessClientId: "cf-id-test",
            cfAccessClientSecret: "cf-secret-test");

        // Agent list works over /broker/rpc
        var listResp = await remoteClient.SendAsync("list", null, agentToken);
        Assert.True(listResp.Ok);
        Assert.Contains("remote_api", listResp.Result!.Value.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain("remote_secret_val_42", listResp.Result.Value.GetRawText(), StringComparison.Ordinal);

        // Invalid token is rejected
        var badResp = await remoteClient.SendAsync("list", null, "hsp_wrong_token");
        Assert.False(badResp.Ok);
        Assert.Equal("unauthorized", badResp.Error!.Code);

        // Admin methods are NEVER allowed on /broker/rpc even with admin token
        var adminAttempt = await remoteClient.SendAsync("admin.secret.list", null, web.AdminToken);
        Assert.False(adminAttempt.Ok);
        Assert.Equal("unknown_method", adminAttempt.Error!.Code);
    }

    // =========================================================================
    // 6. Audit Anchor Anti-Truncation / Anti-Rebuild + Killswitch + Exec Allowlist
    // =========================================================================

    [Fact]
    public async Task AuditAnchor_DetectsDeletionAndRebuild_AndKillswitchRevokesAll()
    {
        var dir = SubDir("anchor-killswitch");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);

        var (_, token1) = policy.CreateProfile("a1", ["shared"], allowExec: true, allowedExecCommands: ["echo"]);
        var (_, token2) = policy.CreateProfile("a2", ["shared"], allowHttp: true);

        var broker = new BrokerService(vault, policy, audit);

        // Exec command allowlist: 'sh' is denied while 'echo' is allowed
        var deniedExec = await broker.ExecAsync(token1, new BrokerExecRequest("sh", ["-c", "echo hi"]));
        Assert.False(deniedExec.Ok);
        Assert.Equal(AuditDecision.DenyPolicy, deniedExec.Decision);

        // Chain is valid and anchored in vault.enc
        Assert.True(audit.VerifyChain().IsValid);
        var anchor = vault.GetAuditAnchor();
        Assert.NotNull(anchor);
        Assert.True(anchor!.LastSeq >= 1);

        // Tamper attack: delete audit.jsonl and create a brand-new valid chain from seq 1!
        File.Delete(audit.AuditFilePath);
        var freshAudit = AgenticAuditLog.OpenInDirectory(dir);
        freshAudit.Append("fake", "fake_action", AuditDecision.Allow);
        // Without anchor, freshAudit looks valid; WITH vault anchor, tampering is caught!
        Assert.True(freshAudit.VerifyChain().IsValid);
        var anchoredCheck = freshAudit.VerifyChain(anchor);
        Assert.False(anchoredCheck.IsValid);
        Assert.Contains("rebuilt", anchoredCheck.ErrorMessage ?? "", StringComparison.OrdinalIgnoreCase);

        // Killswitch: revoke all active profiles at once
        var revokedCount = policy.RevokeAllProfiles();
        Assert.Equal(2, revokedCount);
        Assert.Null(policy.AuthenticateToken(token1));
        Assert.Null(policy.AuthenticateToken(token2));
    }

    // =========================================================================
    // 7. Optional Telegram Settings Toggle (off by default, token encrypted)
    // =========================================================================

    [Fact]
    public async Task TelegramSettings_DisabledByDefault_ToggleableAndTokenEncryptedInVault()
    {
        var dir = SubDir("telegram-toggle");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);

        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(ListenAddress: "127.0.0.1:0", AdminToken: "hsp_admin_tg_test"));

        using var adminHttp = CreateAdminClient(web.BaseUrl, web.AdminToken);

        // Disabled by default
        var initial = await adminHttp.GetStringAsync("/api/settings");
        Assert.Contains("\"enabled\":false", initial, StringComparison.OrdinalIgnoreCase);

        // Enable with bot token + chatId
        using (var enableResp = await adminHttp.PostAsync(
            "/api/settings/telegram",
            new StringContent("""{"enabled":true,"chatId":"999111222","botToken":"123456:FAKE_TG_TOKEN_XYZ"}""", Encoding.UTF8, "application/json")))
        {
            Assert.Equal(HttpStatusCode.OK, enableResp.StatusCode);
            var text = await enableResp.Content.ReadAsStringAsync();
            Assert.Contains("\"enabled\":true", text, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("\"hasBotToken\":true", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("FAKE_TG_TOKEN_XYZ", text, StringComparison.Ordinal);
        }

        // Bot token MUST NOT appear in plaintext policy.json
        var policyJson = await File.ReadAllTextAsync(policy.PolicyFilePath);
        Assert.DoesNotContain("FAKE_TG_TOKEN_XYZ", policyJson, StringComparison.Ordinal);

        // Toggle back off cleanly
        using (var disableResp = await adminHttp.PostAsync(
            "/api/settings/telegram",
            new StringContent("""{"enabled":false}""", Encoding.UTF8, "application/json")))
        {
            Assert.Equal(HttpStatusCode.OK, disableResp.StatusCode);
            var text = await disableResp.Content.ReadAsStringAsync();
            Assert.Contains("\"enabled\":false", text, StringComparison.OrdinalIgnoreCase);
        }
    }

    // =========================================================================
    // 8. Audit Hardening Regression Tests (LAN SSRF, Hex Redaction, Bitwarden Rotate Guard, Request Validation)
    // =========================================================================

    [Theory]
    [InlineData("10.0.0.1", true)]
    [InlineData("172.16.5.10", true)]
    [InlineData("192.168.1.1", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("169.254.169.254", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fd12:3456::1", true)]
    [InlineData("1.1.1.1", false)]
    [InlineData("93.184.216.34", false)]
    public void HostPolicy_BlocksRfc1918CgnatAndIpv6UlaAddresses(string ipText, bool expectedBlocked)
    {
        var ip = IPAddress.Parse(ipText);
        Assert.Equal(expectedBlocked, HostPolicy.IsBlockedInternalAddress(ip));
    }

    [Fact]
    public void SecretRedactor_ScrubsHexLowerAndUpperVariants_AndBitwardenRotateRefused()
    {
        const string secret = "hasp_hex_test_99";
        var hexLower = Convert.ToHexStringLower(Encoding.UTF8.GetBytes(secret));
        var hexUpper = hexLower.ToUpperInvariant();

        var res = SecretRedactor.Redact($"lower={hexLower} upper={hexUpper}", [secret]);
        Assert.DoesNotContain(hexLower, res.RedactedText, StringComparison.Ordinal);
        Assert.DoesNotContain(hexUpper, res.RedactedText, StringComparison.Ordinal);
        Assert.Equal(2, res.RedactionsCount);

        var dir = SubDir("bw-rotate-guard");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        vault.SetSecret("bw_only", "", backend: SecretBackend.Bitwarden, externalRef: "bw://myitem/password");
        Assert.Throws<InvalidOperationException>(() => vault.RotateSecret("bw_only", "new-local-val"));
    }

    [Fact]
    public async Task RequestSecret_InvalidPathDoesNotBurnOneTimeToken_AndBrokerRpcCapsPayload()
    {
        var dir = SubDir("req-validation-retry");
        using var vault = VaultStore.InitializeWithKeyFile(dir);
        var policy = PolicyEngine.LoadOrCreate(dir);
        var audit = AgenticAuditLog.OpenAnchored(dir, vault);
        var secretRequests = new SecretRequestCoordinator();
        var (_, agentToken) = policy.CreateProfile("t3", ["shared"], allowHttp: true);

        string? webUrl = null;
        var broker = new BrokerService(vault, policy, audit, secretRequests: secretRequests, baseUrlProvider: () => webUrl);
        await using var web = await HaspWebHost.StartAsync(
            vault,
            policy,
            audit,
            new HaspWebOptions(
                ListenAddress: "127.0.0.1:0",
                AdminToken: "hsp_admin_audit_reg",
                BrokerDispatcher: broker,
                SecretRequests: secretRequests));
        webUrl = web.BaseUrl;

        var reqRes = broker.RequestSecret(agentToken, new BrokerRequestSecretRequest("retry_key", "Testing validation"));
        Assert.True(reqRes.Ok);

        using var http = new HttpClient { BaseAddress = new Uri(web.BaseUrl) };

        // Submit with invalid path (missing leading '/') -> 400, token stays Pending!
        using (var badReq = new HttpRequestMessage(HttpMethod.Post, $"/request-api/{reqRes.Value!.Token}/submit")
        {
            Content = new StringContent("""{"backend":"Local","value":"valid_secret_1234","allowedPaths":["no-leading-slash"]}""", Encoding.UTF8, "application/json")
        })
        {
            badReq.Headers.Add("X-Hasp-Request", "1");
            using var badResp = await http.SendAsync(badReq);
            Assert.Equal(HttpStatusCode.BadRequest, badResp.StatusCode);
        }

        // Retry with valid path -> succeeds!
        using (var okReq = new HttpRequestMessage(HttpMethod.Post, $"/request-api/{reqRes.Value.Token}/submit")
        {
            Content = new StringContent("""{"backend":"Local","value":"valid_secret_1234","allowedPaths":["/v1/**"]}""", Encoding.UTF8, "application/json")
        })
        {
            okReq.Headers.Add("X-Hasp-Request", "1");
            using var okResp = await http.SendAsync(okReq);
            Assert.Equal(HttpStatusCode.OK, okResp.StatusCode);
        }

        // Oversized > 1 MiB payload to /broker/rpc -> 413 Payload Too Large
        var bigPayload = new string('A', 1024 * 1024 + 64);
        using (var bigReq = new HttpRequestMessage(HttpMethod.Post, "/broker/rpc")
        {
            Content = new StringContent($"{{\"method\":\"ping\",\"pad\":\"{bigPayload}\"}}", Encoding.UTF8, "application/json")
        })
        {
            bigReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", agentToken);
            bigReq.Headers.Add("X-Hasp-Request", "1");
            using var bigResp = await http.SendAsync(bigReq);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, bigResp.StatusCode);
        }
    }

    // =========================================================================
    // Helpers
    // =========================================================================

    private static HttpClient CreateAdminClient(string baseUrl, string adminToken)
    {
        var client = new HttpClient { BaseAddress = new Uri(baseUrl) };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminToken);
        client.DefaultRequestHeaders.Add("X-Hasp-Request", "1");
        return client;
    }

    private static async Task<ApprovalRequestView> WaitForPendingApprovalAsync(HttpClient adminHttp)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            var json = await adminHttp.GetStringAsync("/api/approvals?pendingOnly=true");
            var list = JsonSerializer.Deserialize<ApprovalRequestView[]>(json, HaspJson.Compact);
            if (list is { Length: > 0 })
            {
                return list[0];
            }

            await Task.Delay(25);
        }

        throw new TimeoutException("Timed out waiting for pending approval request.");
    }

    private static async Task<LoopbackTestServer> StartLoopbackHttpServerAsync(RequestDelegate handler)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));

        var app = builder.Build();
        app.Run(handler);
        await app.StartAsync();

        var server = app.Services.GetRequiredService<IServer>();
        var address = server.Features.Get<IServerAddressesFeature>()!.Addresses.First().TrimEnd('/');
        var uri = new Uri(address);
        return new LoopbackTestServer(app, address, $"{uri.Host}:{uri.Port}");
    }

    private sealed class LoopbackTestServer(WebApplication app, string baseUrl, string hostPort) : IAsyncDisposable
    {
        public string BaseUrl { get; } = baseUrl;
        public string HostPort { get; } = hostPort;

        public async ValueTask DisposeAsync()
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }
}
