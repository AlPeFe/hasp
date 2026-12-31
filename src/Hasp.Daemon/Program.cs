using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Hasp.Core;
using Hasp.Daemon;
using Hasp.Web;

return await DaemonEntrypoint.RunAsync(args);

public static class DaemonEntrypoint
{
    public const string Version = "0.3.0";

    public static async Task<int> RunAsync(string[] args)
    {
        var nonDumpable = ProcessHardening.TryDisableProcessDumping();
        string? vaultDir = null;
        string? socketPath = null;
        string? uiListen = null;
        string? publicUrl = Environment.GetEnvironmentVariable("HASP_PUBLIC_URL");
        var allowNonLoopback = false;
        var usePassphrase = false;
        string? adminToken = Environment.GetEnvironmentVariable("HASP_ADMIN_TOKEN");

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    PrintHelp();
                    return 0;

                case "-v":
                case "--version":
                    Console.WriteLine($"haspd {Version}");
                    return 0;

                case "--dir":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Error: --dir requires a path.");
                        return 1;
                    }

                    vaultDir = args[++i];
                    break;

                case "--socket":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Error: --socket requires a path.");
                        return 1;
                    }

                    socketPath = args[++i];
                    break;

                case "--ui-listen":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Error: --ui-listen requires a host:port value (e.g. 127.0.0.1:8443).");
                        return 1;
                    }

                    uiListen = args[++i];
                    break;

                case "--public-url":
                    if (i + 1 >= args.Length)
                    {
                        Console.Error.WriteLine("Error: --public-url requires an http:// or https:// base URL.");
                        return 1;
                    }

                    publicUrl = args[++i];
                    break;

                case "--unsafe-allow-non-loopback":
                    allowNonLoopback = true;
                    break;

                case "--passphrase":
                    usePassphrase = true;
                    break;

                default:
                    Console.Error.WriteLine($"Error: Unknown option '{arg}'. Run 'haspd --help' for usage.");
                    return 1;
            }
        }

        // Validate --ui-listen loopback policy immediately before opening vault or binding sockets.
        ValidatedListenAddress? validatedUi = null;
        if (!string.IsNullOrWhiteSpace(uiListen))
        {
            try
            {
                validatedUi = ListenAddressValidator.ParseAndValidate(uiListen, allowNonLoopback);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                return 1;
            }
        }

        vaultDir ??= Environment.GetEnvironmentVariable("HASP_DIR");
        if (string.IsNullOrWhiteSpace(vaultDir))
        {
            vaultDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".hasp");
        }

        socketPath ??= Environment.GetEnvironmentVariable("HASP_SOCKET");
        if (string.IsNullOrWhiteSpace(socketPath))
        {
            socketPath = "/run/hasp/hasp.sock";
        }

        VaultStore vault;
        try
        {
            if (usePassphrase || VaultStore.IsPassphraseProtected(vaultDir))
            {
                var passphrase = Environment.GetEnvironmentVariable("HASP_PASSPHRASE");
                if (string.IsNullOrWhiteSpace(passphrase))
                {
                    if (Console.IsInputRedirected)
                    {
                        passphrase = Console.In.ReadLine();
                    }
                    else
                    {
                        passphrase = ReadHiddenLine("Vault passphrase: ");
                    }
                }

                if (string.IsNullOrWhiteSpace(passphrase))
                {
                    Console.Error.WriteLine("Error: Vault passphrase is required (set HASP_PASSPHRASE or enter interactively).");
                    return 1;
                }

                vault = VaultStore.OpenWithPassphrase(vaultDir, passphrase);
            }
            else
            {
                vault = VaultStore.OpenWithKeyFile(vaultDir);
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error opening vault in '{vaultDir}': {ex.Message}");
            return 1;
        }

        using (vault)
        {
            var policy = PolicyEngine.LoadOrCreate(vaultDir);
            if (!string.IsNullOrWhiteSpace(publicUrl))
            {
                policy.UpdatePublicBaseUrl(publicUrl);
            }

            var audit = AgenticAuditLog.OpenAnchored(vaultDir, vault);
            var bwResolver = new BitwardenSecretResolver(vault);
            var approvals = new ApprovalCoordinator();
            var secretRequests = new SecretRequestCoordinator();

            await using var telegram = new TelegramNotifier(vault, policy, approvals, audit);
            approvals.SetNotifier(telegram);
            telegram.StartPollingIfNeeded();

            string? resolvedUiBaseUrl = null;
            var broker = new BrokerService(
                vault,
                policy,
                audit,
                secretResolver: bwResolver,
                approvals: approvals,
                secretRequests: secretRequests,
                baseUrlProvider: () => resolvedUiBaseUrl);

            var generatedAdminToken = false;
            var hasMasterPassword = policy.HasAdminPassword();
            if (string.IsNullOrWhiteSpace(adminToken) && !hasMasterPassword)
            {
                adminToken = $"hsp_admin_{VaultCrypto.ToBase64Url(VaultCrypto.GenerateRandomBytes(24))}";
                generatedAdminToken = true;
            }

            await using var ipcServer = new UnixSocketServer(socketPath, vault, policy, audit, broker, adminToken);
            HaspWebServer? webServer = null;

            using var shutdownCts = new CancellationTokenSource();
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                shutdownCts.Cancel();
            };
            using var sigTermReg = OperatingSystem.IsWindows()
                ? null
                : PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx =>
                {
                    ctx.Cancel = true;
                    try
                    {
                        shutdownCts.Cancel();
                    }
                    catch
                    {
                        // Ignore shutdown race.
                    }
                });
            using var sigIntReg = OperatingSystem.IsWindows()
                ? null
                : PosixSignalRegistration.Create(PosixSignal.SIGINT, ctx =>
                {
                    ctx.Cancel = true;
                    try
                    {
                        shutdownCts.Cancel();
                    }
                    catch
                    {
                        // Ignore shutdown race.
                    }
                });

            try
            {
                ipcServer.Start();
                Console.Error.WriteLine($"haspd {Version} listening on unix://{ipcServer.SocketPath} (mode 0660)");
                Console.Error.WriteLine($"Vault: {vault.VaultDirectory} ({vault.Count} secrets, {policy.ListProfiles(includeRevoked: false).Count} active profiles)");

                if (validatedUi is not null)
                {
                    webServer = await HaspWebHost.StartAsync(
                        vault,
                        policy,
                        audit,
                        new HaspWebOptions(
                            ListenAddress: uiListen!,
                            AllowNonLoopback: allowNonLoopback,
                            AdminToken: adminToken,
                            Version: Version,
                            PublicBaseUrl: policy.GetPublicBaseUrl(),
                            EnableRemoteBroker: true,
                            BrokerDispatcher: broker,
                            BitwardenResolver: bwResolver,
                            Approvals: approvals,
                            SecretRequests: secretRequests,
                            TelegramNotifier: telegram,
                            AllowGeneratedAdminToken: !hasMasterPassword),
                        shutdownCts.Token).ConfigureAwait(false);

                    resolvedUiBaseUrl = webServer.ListenUrl;
                    Console.Error.WriteLine($"Web UI + Remote Broker RPC listening on {webServer.ListenUrl} (PR_SET_DUMPABLE={(nonDumpable ? "0" : "default")})");
                    if (hasMasterPassword)
                    {
                        Console.Error.WriteLine($"Web UI auth: Master Password (PBKDF2-SHA512){(!string.IsNullOrWhiteSpace(adminToken) ? " + HASP_ADMIN_TOKEN" : "")}");
                    }
                    else if (generatedAdminToken)
                    {
                        Console.Error.WriteLine($"Ephemeral admin token (set HASP_ADMIN_TOKEN or run 'hasp admin set-password'): {webServer.AdminToken}");
                    }
                }

                audit.Append("haspd", "daemon.start", AuditDecision.Allow, note: $"socket={ipcServer.SocketPath} ui={(webServer is not null ? webServer.ListenUrl : "disabled")}");

                try
                {
                    await Task.Delay(Timeout.Infinite, shutdownCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Graceful shutdown requested.
                }

                audit.Append("haspd", "daemon.stop", AuditDecision.Allow);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Fatal error: {ex.Message}");
                return 1;
            }
            finally
            {
                if (webServer is not null)
                {
                    await webServer.DisposeAsync().ConfigureAwait(false);
                }
            }
        }

        return 0;
    }

    private static string ReadHiddenLine(string prompt)
    {
        Console.Error.Write(prompt);
        var chars = new List<char>();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                break;
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (chars.Count > 0)
                {
                    chars.RemoveAt(chars.Count - 1);
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                chars.Add(key.KeyChar);
            }
        }

        var result = new string(chars.ToArray());
        chars.Clear();
        return result;
    }

    private static void PrintHelp()
    {
        Console.WriteLine($"""
            haspd {Version} — Hasp blind secret broker daemon

            Usage:
              haspd [options]

            Options:
              --dir <path>                 Vault directory (default: $HASP_DIR or ~/.hasp)
              --socket <path>              Unix domain socket path (default: $HASP_SOCKET or /run/hasp/hasp.sock)
              --ui-listen <host:port>      Enable Web UI + remote agent RPC (loopback only by default, e.g. 127.0.0.1:8443)
              --public-url <url>           Public base URL for one-time request links (e.g. https://hasp.example.com)
              --unsafe-allow-non-loopback  Allow binding --ui-listen to a non-loopback address (NOT recommended)
              --passphrase                 Unlock passphrase-protected vault (reads HASP_PASSPHRASE or TTY)
              -v, --version                Print version
              -h, --help                   Show this help

            Environment:
              HASP_DIR                     Default vault directory
              HASP_SOCKET                  Default Unix socket path
              HASP_ADMIN_TOKEN             Admin bearer token for Web UI and admin IPC methods
              HASP_PUBLIC_URL              Public base URL (e.g. behind Cloudflare Tunnel)
              HASP_PASSPHRASE              Passphrase for passphrase-protected vaults
              BW_SESSION                   Optional Bitwarden CLI session token (or store encrypted in vault.enc)
            """);
    }
}
