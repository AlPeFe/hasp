using System.Text.Json;
using Hasp.Cli;
using Hasp.Core;
using Hasp.Daemon;

return await HaspCliApp.RunAsync(args);

public static class HaspCliApp
{
    public const string Version = "0.3.0";

    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0)
        {
            PrintRootHelp();
            return 0;
        }

        // Allow global --dir <path> before subcommand as well as after.
        string? globalDir = null;
        var rest = new List<string>(args.Length);
        for (var i = 0; i < args.Length; i++)
        {
            if (rest.Count == 0 && args[i] == "--dir" && i + 1 < args.Length)
            {
                globalDir = args[++i];
                continue;
            }

            rest.Add(args[i]);
        }

        if (rest.Count == 0)
        {
            PrintRootHelp();
            return 0;
        }

        var cmd = rest[0].ToLowerInvariant();
        var subArgs = rest.Skip(1).ToArray();

        try
        {
            return cmd switch
            {
                "-h" or "--help" or "help" => PrintRootHelpAndExit(),
                "-v" or "--version" or "version" => PrintVersion(),
                "init" => HandleInit(subArgs, globalDir),
                "set" => HandleSet(subArgs, globalDir),
                "list" or "ls" => HandleList(subArgs, globalDir),
                "rotate" => HandleRotate(subArgs, globalDir),
                "rm" or "remove" or "delete" => HandleRm(subArgs, globalDir),
                "profile" => HandleProfile(subArgs, globalDir),
                "admin" => HandleAdmin(subArgs, globalDir),
                "revoke" => HandleKillswitchRevoke(subArgs, globalDir),
                "bitwarden" or "bw" => await HandleBitwardenAsync(subArgs, globalDir).ConfigureAwait(false),
                "telegram" or "tg" => await HandleTelegramAsync(subArgs, globalDir).ConfigureAwait(false),
                "audit" => HandleAudit(subArgs, globalDir),
                "export" => HandleExport(subArgs, globalDir),
                "import" => HandleImport(subArgs, globalDir),
                "run" => await HandleRunAsync(subArgs, globalDir).ConfigureAwait(false),
                "mcp" => await HandleMcpAsync(subArgs, globalDir).ConfigureAwait(false),
                _ => FailUsage($"Unknown command '{rest[0]}'. Run 'hasp --help' for usage.")
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static int HandleInit(string[] args, string? globalDir)
    {
        var dir = globalDir;
        var usePassphrase = false;
        var force = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h":
                case "--help":
                    Console.WriteLine("""
                        Usage: hasp init [--dir <path>] [--passphrase] [--force]

                        Initializes an encrypted Hasp vault, master key (0600) or passphrase KDF,
                        and default policy.json (shared scope).
                        """);
                    return 0;
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--passphrase":
                    usePassphrase = true;
                    break;
                case "--force":
                    force = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp init'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        VaultStore vault;
        if (usePassphrase)
        {
            var passphrase = TerminalPrompt.ReadPassphrase("New vault passphrase: ", confirm: true, "HASP_PASSPHRASE");
            vault = VaultStore.InitializeWithPassphrase(vaultDir, passphrase, overwrite: force);
        }
        else
        {
            vault = VaultStore.InitializeWithKeyFile(vaultDir, overwrite: force);
        }

        using (vault)
        {
            var policy = PolicyEngine.LoadOrCreate(vaultDir);
            var audit = AgenticAuditLog.OpenInDirectory(vaultDir);
            audit.Append("cli-admin", "vault.init", AuditDecision.Allow, note: usePassphrase ? "mode=passphrase" : "mode=keyfile");

            Console.WriteLine($"Initialized Hasp vault in {vault.VaultDirectory}");
            Console.WriteLine($"  Vault:  {vault.VaultFilePath}");
            Console.WriteLine(usePassphrase
                ? "  Mode:   passphrase (PBKDF2-SHA512 600,000 iterations)"
                : $"  Key:    {vault.KeyFilePath} (mode 0600)");
            Console.WriteLine($"  Policy: {policy.PolicyFilePath} (default scope: shared)");
        }

        return 0;
    }

    private static int HandleSet(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage: hasp set <name> [options]

                Reads the secret value securely from stdin or a hidden TTY prompt (for --backend local).
                Secret values are never accepted as CLI flags.

                Options:
                  --backend <local|bitwarden>  Storage backend (default: local = vault.enc)
                  --bw-ref <ref>               Bitwarden item reference (e.g. bw://github/password or bw://stripe/fields.API_KEY)
                  --scopes <s1,s2>             Comma-separated scopes (default: shared)
                  --hosts <h1,h2>              Comma-separated allowed_hosts patterns (e.g. api.github.com,*.example.com)
                  --methods <m1,m2>            Optional allowed HTTP methods (e.g. GET,POST)
                  --paths <p1,p2>              Optional allowed URL path globs (e.g. /repos/org/**)
                  --require-approval           Require human approval on each blind use (ask mode)
                  --allow-approval-raw-read    Allow one-time human-approved raw read via hasp_get (break-glass)
                  --allow-local-exec           Allow blind local subprocess injection via 'hasp run' / hasp_local_exec
                  --desc <text>                Human description
                  --env <VAR_NAME>             Environment variable name used for hasp_exec / .env export
                  --tags <t1,t2>               Comma-separated tags
                  --allow-raw-read             Explicitly allow automatic raw read if profile also permits it (default: false)
                  --dir <path>                 Vault directory
                """);
            return 0;
        }

        string? name = null;
        var dir = globalDir;
        var scopes = new List<string>();
        var hosts = new List<string>();
        var methods = new List<string>();
        var paths = new List<string>();
        var tags = new List<string>();
        var description = "";
        string? envVar = null;
        var allowRawRead = false;
        var requireApproval = false;
        var allowApprovalRawRead = false;
        var allowLocalExec = false;
        var backend = SecretBackend.Local;
        string? bwRef = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--backend":
                {
                    var bRaw = RequireValue(args, ref i, "--backend");
                    if (!Enum.TryParse<SecretBackend>(bRaw, ignoreCase: true, out backend))
                    {
                        return FailUsage($"Invalid --backend '{bRaw}'. Use 'local' or 'bitwarden'.");
                    }

                    break;
                }
                case "--bw-ref":
                case "--ref":
                    bwRef = RequireValue(args, ref i, arg);
                    backend = SecretBackend.Bitwarden;
                    break;
                case "--scopes":
                case "--scope":
                    scopes.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                    break;
                case "--hosts":
                case "--host":
                case "--allowed-hosts":
                    hosts.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                    break;
                case "--methods":
                case "--allowed-methods":
                    methods.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                    break;
                case "--paths":
                case "--allowed-paths":
                    paths.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                    break;
                case "--require-approval":
                    requireApproval = true;
                    break;
                case "--allow-approval-raw-read":
                    allowApprovalRawRead = true;
                    break;
                case "--allow-local-exec":
                    allowLocalExec = true;
                    break;
                case "--desc":
                case "--description":
                    description = RequireValue(args, ref i, arg);
                    break;
                case "--env":
                    envVar = RequireValue(args, ref i, "--env");
                    break;
                case "--tags":
                    tags.AddRange(SplitCsv(RequireValue(args, ref i, "--tags")));
                    break;
                case "--allow-raw-read":
                    allowRawRead = true;
                    break;
                case "--value":
                case "-V":
                    return FailUsage("Refusing --value flag: never pass secrets in CLI argv. Pipe via stdin or use the hidden TTY prompt.");
                default:
                    if (arg.StartsWith('-'))
                    {
                        return FailUsage($"Unknown option '{arg}' for 'hasp set'.");
                    }

                    if (name is not null)
                    {
                        return FailUsage($"Unexpected positional argument '{arg}'.");
                    }

                    name = arg;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Secret name is required: hasp set <name> [options]");
        }

        foreach (var h in hosts)
        {
            if (!HostPolicy.IsValidHostPattern(h))
            {
                return FailUsage($"Invalid host pattern '{h}' in --hosts.");
            }
        }

        if (backend == SecretBackend.Bitwarden && !BitwardenSecretResolver.IsValidReference(bwRef))
        {
            return FailUsage("Bitwarden backend requires a valid --bw-ref (e.g. bw://item-name/password or bw://item-name/fields.API_KEY).");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var audit = AgenticAuditLog.OpenAnchored(vaultDir, vault);

        var secretValue = backend == SecretBackend.Local
            ? TerminalPrompt.ReadSecretFromStdinOrTty($"Secret value for '{name}': ")
            : string.Empty;

        var meta = vault.SetSecret(
            name: name,
            value: secretValue,
            description: description,
            scopes: scopes.Count == 0 ? null : scopes,
            allowedHosts: hosts,
            allowRawRead: allowRawRead,
            envVarName: envVar,
            tags: tags,
            backend: backend,
            externalRef: bwRef,
            allowedMethods: methods,
            allowedPaths: paths,
            requireApproval: requireApproval,
            allowApprovalRawRead: allowApprovalRawRead,
            allowLocalExec: allowLocalExec);

        audit.Append("cli-admin", "secret.set", AuditDecision.Allow, secretName: meta.Name, note: $"backend={meta.Backend} scopes={string.Join(",", meta.Scopes)} localExec={meta.AllowLocalExec}");

        Console.WriteLine($"Stored secret '{meta.Name}' (backend: {meta.Backend}; scopes: {string.Join(", ", meta.Scopes)}; hosts: {(meta.AllowedHosts.Length == 0 ? "none" : string.Join(", ", meta.AllowedHosts))}; local-exec: {(meta.AllowLocalExec ? "yes" : "no")}; approval: {(meta.RequireApproval ? "ask" : "auto")}; raw-approval: {(meta.AllowApprovalRawRead ? "yes" : "no")}; rotations: {meta.RotationCount})");
        return 0;
    }

    private static int HandleList(string[] args, string? globalDir)
    {
        var dir = globalDir;
        string? scope = null;
        var json = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h":
                case "--help":
                    Console.WriteLine("Usage: hasp list [--scope <scope>] [--json] [--dir <path>]");
                    return 0;
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--scope":
                    scope = RequireValue(args, ref i, "--scope");
                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp list'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var items = vault.ListMetadata(scope);

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(items, HaspJson.Indented));
            return 0;
        }

        if (items.Count == 0)
        {
            Console.WriteLine("(no secrets)");
            return 0;
        }

        Console.WriteLine($"{"NAME",-22} {"BACKEND",-10} {"SCOPES",-16} {"ALLOWED HOSTS",-24} {"APPROVAL",-10} {"ROT",-4} DESCRIPTION");
        foreach (var item in items)
        {
            var scopesText = string.Join(",", item.Scopes);
            var hostsText = item.AllowedHosts.Length == 0 ? "-" : string.Join(",", item.AllowedHosts);
            var aprText = item.RequireApproval
                ? (item.AllowApprovalRawRead ? "ask+raw" : "ask")
                : (item.AllowApprovalRawRead ? "raw-ask" : (item.AllowRawRead ? "raw-auto" : "auto"));
            Console.WriteLine($"{item.Name,-22} {item.Backend,-10} {scopesText,-16} {hostsText,-24} {aprText,-10} {item.RotationCount,-4} {item.Description}");
        }

        return 0;
    }

    private static int HandleRotate(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("Usage: hasp rotate <name> [--dir <path>]");
            return 0;
        }

        string? name = null;
        var dir = globalDir;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--value":
                    return FailUsage("Refusing --value flag: provide the new value via stdin or hidden TTY prompt.");
                default:
                    if (args[i].StartsWith('-'))
                    {
                        return FailUsage($"Unknown option '{args[i]}' for 'hasp rotate'.");
                    }

                    name ??= args[i];
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Secret name is required: hasp rotate <name>");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        var newValue = TerminalPrompt.ReadSecretFromStdinOrTty($"New value for '{name}': ");
        var meta = vault.RotateSecret(name, newValue);
        audit.Append("cli-admin", "secret.rotate", AuditDecision.Allow, secretName: meta.Name, note: $"rotation={meta.RotationCount}");

        Console.WriteLine($"Rotated secret '{meta.Name}' (rotation count: {meta.RotationCount})");
        return 0;
    }

    private static int HandleRm(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("Usage: hasp rm <name> [--dir <path>]");
            return 0;
        }

        string? name = null;
        var dir = globalDir;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--dir")
            {
                dir = RequireValue(args, ref i, "--dir");
            }
            else if (args[i].StartsWith('-'))
            {
                return FailUsage($"Unknown option '{args[i]}' for 'hasp rm'.");
            }
            else
            {
                name ??= args[i];
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Secret name is required: hasp rm <name>");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        var removed = vault.RemoveSecret(name);
        if (!removed)
        {
            Console.Error.WriteLine($"Secret '{name}' not found.");
            return 1;
        }

        audit.Append("cli-admin", "secret.rm", AuditDecision.Allow, secretName: name);
        Console.WriteLine($"Removed secret '{name}'.");
        return 0;
    }

    private static int HandleProfile(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage:
                  hasp profile add <name> --scopes <s1,s2> [--allow-exec] [--allow-raw-read] [--no-http] [--rpm 60] [--json] [--dir <path>]
                  hasp profile list [--active-only] [--json] [--dir <path>]
                  hasp profile revoke <name> [--dir <path>]
                  hasp profile rotate <name> [--json] [--dir <path>]
                  hasp profile rm <name> [--dir <path>]
                """);
            return 0;
        }

        var action = args[0].ToLowerInvariant();
        var subArgs = args.Skip(1).ToArray();

        return action switch
        {
            "add" or "create" => HandleProfileAdd(subArgs, globalDir),
            "list" or "ls" => HandleProfileList(subArgs, globalDir),
            "revoke" => HandleProfileRevoke(subArgs, globalDir),
            "rotate" => HandleProfileRotate(subArgs, globalDir),
            "rm" or "delete" => HandleProfileRm(subArgs, globalDir),
            _ => FailUsage($"Unknown profile action '{args[0]}'. Use add, list, revoke, rotate, or rm.")
        };
    }

    private static int HandleProfileAdd(string[] args, string? globalDir)
    {
        string? name = null;
        var dir = globalDir;
        var scopes = new List<string>();
        var allowHttp = true;
        var allowExec = false;
        var allowLocalExec = false;
        var allowRawRead = false;
        var allowedCommands = new List<string>();
        var rpm = 60;
        var json = false;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--scopes":
                case "--scope":
                    scopes.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                    break;
                case "--allow-exec":
                    allowExec = true;
                    break;
                case "--allow-local-exec":
                    allowLocalExec = true;
                    break;
                case "--allow-commands":
                case "--allowed-commands":
                    allowedCommands.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                    break;
                case "--allow-raw-read":
                    allowRawRead = true;
                    break;
                case "--no-http":
                    allowHttp = false;
                    break;
                case "--rpm":
                    if (!int.TryParse(RequireValue(args, ref i, "--rpm"), out rpm) || rpm < 0)
                    {
                        return FailUsage("--rpm must be a non-negative integer.");
                    }

                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    if (arg.StartsWith('-'))
                    {
                        return FailUsage($"Unknown option '{arg}' for 'hasp profile add'.");
                    }

                    name ??= arg;
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Profile name is required: hasp profile add <name> --scopes <s1,s2>");
        }

        if (scopes.Count == 0)
        {
            return FailUsage("--scopes <s1,s2> is required when creating a profile.");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        var (profile, rawToken) = policy.CreateProfile(name, scopes, allowHttp, allowExec, allowRawRead, rpm, allowedCommands, allowLocalExec);
        audit.Append("cli-admin", "profile.add", AuditDecision.Allow, note: $"profile={profile.Name} scopes={string.Join(",", profile.Scopes)}");

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { profile, token = rawToken }, HaspJson.Indented));
            return 0;
        }

        Console.WriteLine($"Created agent profile '{profile.Name}'");
        Console.WriteLine($"  Scopes: {string.Join(", ", profile.Scopes)}");
        Console.WriteLine($"  Perms:  http={(profile.AllowHttp ? "yes" : "no")} exec={(profile.AllowExec ? "yes" : "no")} local-exec={(profile.AllowLocalExec ? "yes" : "no")} raw-read={(profile.AllowRawRead ? "yes" : "no")} rpm={profile.MaxRequestsPerMinute}");
        Console.WriteLine($"  Token:  {rawToken}");
        Console.Error.WriteLine("Save this token now (e.g. as HASP_TOKEN) — it cannot be retrieved again.");
        return 0;
    }

    private static int HandleProfileList(string[] args, string? globalDir)
    {
        var dir = globalDir;
        var activeOnly = false;
        var json = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--active-only":
                    activeOnly = true;
                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp profile list'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var profiles = policy.ListProfiles(includeRevoked: !activeOnly);

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(profiles, HaspJson.Indented));
            return 0;
        }

        if (profiles.Count == 0)
        {
            Console.WriteLine("(no agent profiles)");
            return 0;
        }

        Console.WriteLine($"{"NAME",-16} {"PREFIX",-14} {"SCOPES",-20} {"HTTP",-5} {"EXEC",-5} {"LOCAL",-6} {"RAW",-5} {"RPM",-5} STATUS");
        foreach (var p in profiles)
        {
            Console.WriteLine(
                $"{p.Name,-16} {p.TokenPrefix,-14} {string.Join(",", p.Scopes),-20} {(p.AllowHttp ? "yes" : "no"),-5} {(p.AllowExec ? "yes" : "no"),-5} {(p.AllowLocalExec ? "yes" : "no"),-6} {(p.AllowRawRead ? "yes" : "no"),-5} {p.MaxRequestsPerMinute,-5} {(p.Revoked ? "revoked" : "active")}");
        }

        return 0;
    }

    private static int HandleProfileRevoke(string[] args, string? globalDir)
    {
        string? name = null;
        var dir = globalDir;
        var all = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--dir")
            {
                dir = RequireValue(args, ref i, "--dir");
            }
            else if (args[i] == "--all")
            {
                all = true;
            }
            else if (args[i].StartsWith('-'))
            {
                return FailUsage($"Unknown option '{args[i]}' for 'hasp profile revoke'.");
            }
            else
            {
                name ??= args[i];
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        if (all)
        {
            var count = policy.RevokeAllProfiles();
            audit.Append("cli-admin", "profile.revoke_all", AuditDecision.Allow, note: $"killswitch revoked={count}");
            Console.WriteLine($"KILLSWITCH: Revoked {count} active agent profile(s).");
            return 0;
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Profile name or --all is required: hasp profile revoke <name|--all>");
        }

        if (!policy.RevokeProfile(name))
        {
            Console.Error.WriteLine($"Profile '{name}' not found.");
            return 1;
        }

        audit.Append("cli-admin", "profile.revoke", AuditDecision.Allow, note: $"profile={name}");
        Console.WriteLine($"Revoked agent profile '{name}'.");
        return 0;
    }

    private static int HandleAdmin(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage: hasp admin <set-password|clear-password|status> [--dir <path>]

                Manage the Web Console Master Password (stored as PBKDF2-SHA512 600,000 iterations
                in policy.json; never stored in plaintext and never accepted as a CLI flag).
                """);
            return 0;
        }

        var action = args[0].ToLowerInvariant();
        var dir = globalDir;
        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--password":
                case "-p":
                    return FailUsage("Refusing --password flag: never pass passwords in CLI argv. Pipe via stdin or use the hidden TTY prompt.");
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp admin {action}'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        switch (action)
        {
            case "set-password":
            {
                var password = Console.IsInputRedirected
                    ? TerminalPrompt.ReadSecretFromStdinOrTty("New master password: ")
                    : TerminalPrompt.ReadPassphrase("New master password (12+ chars recommended): ", confirm: true);
                policy.SetAdminPassword(password);
                audit.Append("cli-admin", "admin.password_set", AuditDecision.Allow, note: "PBKDF2-SHA512 600000 iterations");
                Console.WriteLine("Updated Web Console Master Password (PBKDF2-SHA512, 600,000 iterations).");
                return 0;
            }

            case "clear-password":
            {
                policy.ClearAdminPassword();
                audit.Append("cli-admin", "admin.password_clear", AuditDecision.Allow);
                Console.WriteLine("Cleared Web Console Master Password (token auth will be used).");
                return 0;
            }

            case "status":
            {
                Console.WriteLine($"Master Password configured: {(policy.HasAdminPassword() ? "yes (PBKDF2-SHA512)" : "no (admin session token mode)")}");
                return 0;
            }

            default:
                return FailUsage($"Unknown admin action '{args[0]}'. Use set-password, clear-password, or status.");
        }
    }

    private static int HandleKillswitchRevoke(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("Usage: hasp revoke --all [--dir <path>]");
            return 0;
        }

        return HandleProfileRevoke(args, globalDir);
    }

    private static async Task<int> HandleBitwardenAsync(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage:
                  hasp bitwarden status [--json] [--dir <path>]
                  hasp bitwarden session [--clear] [--dir <path>]   Store or clear encrypted BW_SESSION in vault.enc
                  hasp bitwarden sync [--dir <path>]                Sync Bitwarden CLI cache
                """);
            return 0;
        }

        var action = args[0].ToLowerInvariant();
        var subArgs = args.Skip(1).ToArray();
        var dir = globalDir;
        var json = false;
        var clear = false;

        for (var i = 0; i < subArgs.Length; i++)
        {
            switch (subArgs[i])
            {
                case "--dir":
                    dir = RequireValue(subArgs, ref i, "--dir");
                    break;
                case "--json":
                    json = true;
                    break;
                case "--clear":
                    clear = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{subArgs[i]}' for 'hasp bitwarden {action}'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var bw = new BitwardenSecretResolver(vault);

        switch (action)
        {
            case "status":
            {
                var status = await bw.GetStatusAsync().ConfigureAwait(false);
                if (json)
                {
                    Console.WriteLine(JsonSerializer.Serialize(status, HaspJson.Indented));
                    return status.Available ? 0 : 1;
                }

                Console.WriteLine($"Bitwarden CLI: {(status.Available ? status.Status : "unavailable")}");
                Console.WriteLine($"  Server:         {status.ServerUrl ?? "-"}");
                Console.WriteLine($"  User:           {status.UserEmail ?? "-"}");
                Console.WriteLine($"  Stored Session: {(status.HasStoredSession ? "yes (encrypted in vault.enc)" : "no (uses BW_SESSION env)")}");
                if (!string.IsNullOrWhiteSpace(status.ErrorMessage))
                {
                    Console.WriteLine($"  Detail:         {status.ErrorMessage}");
                }

                return status.Available ? 0 : 1;
            }

            case "session":
            {
                var audit = AgenticAuditLog.OpenAnchored(vaultDir, vault);
                if (clear)
                {
                    vault.RemoveSystemSecret(BitwardenSecretResolver.SessionSystemSecretKey);
                    audit.Append("cli-admin", "bitwarden.session.clear", AuditDecision.Allow);
                    Console.WriteLine("Cleared stored Bitwarden session from vault.enc.");
                    return 0;
                }

                var session = TerminalPrompt.ReadSecretFromStdinOrTty("BW_SESSION token (from 'bw unlock --raw'): ");
                vault.SetSystemSecret(BitwardenSecretResolver.SessionSystemSecretKey, session);
                audit.Append("cli-admin", "bitwarden.session.set", AuditDecision.Allow);
                Console.WriteLine("Stored encrypted BW_SESSION in vault.enc.");
                return 0;
            }

            case "sync":
            {
                await bw.SyncAsync().ConfigureAwait(false);
                Console.WriteLine("Bitwarden vault synced.");
                return 0;
            }

            default:
                return FailUsage($"Unknown bitwarden action '{action}'. Use status, session, or sync.");
        }
    }

    private static async Task<int> HandleTelegramAsync(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage:
                  hasp telegram status [--json] [--dir <path>]
                  hasp telegram enable --chat-id <id> [--set-token] [--dir <path>]
                  hasp telegram disable [--dir <path>]
                  hasp telegram test [--dir <path>]
                """);
            return 0;
        }

        var action = args[0].ToLowerInvariant();
        var subArgs = args.Skip(1).ToArray();
        var dir = globalDir;
        string? chatId = null;
        var setToken = false;
        var json = false;

        for (var i = 0; i < subArgs.Length; i++)
        {
            switch (subArgs[i])
            {
                case "--dir":
                    dir = RequireValue(subArgs, ref i, "--dir");
                    break;
                case "--chat-id":
                    chatId = RequireValue(subArgs, ref i, "--chat-id");
                    break;
                case "--set-token":
                    setToken = true;
                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{subArgs[i]}' for 'hasp telegram {action}'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenAnchored(vaultDir, vault);

        switch (action)
        {
            case "status":
            {
                var cfg = policy.GetTelegramSettings();
                var hasToken = vault.HasSystemSecret(TelegramNotifier.BotTokenSystemSecretKey);
                if (json)
                {
                    Console.WriteLine(JsonSerializer.Serialize(new { cfg.Enabled, cfg.ChatId, hasBotToken = hasToken }, HaspJson.Indented));
                    return 0;
                }

                Console.WriteLine($"Telegram Approvals: {(cfg.Enabled ? "ENABLED" : "DISABLED (optional)")}");
                Console.WriteLine($"  Chat ID:   {cfg.ChatId ?? "-"}");
                Console.WriteLine($"  Bot Token: {(hasToken ? "stored (encrypted in vault.enc)" : "not set")}");
                return 0;
            }

            case "enable":
            {
                var existing = policy.GetTelegramSettings();
                var effectiveChat = chatId ?? existing.ChatId;
                if (string.IsNullOrWhiteSpace(effectiveChat))
                {
                    return FailUsage("--chat-id <id> is required when enabling Telegram for the first time.");
                }

                if (setToken || !vault.HasSystemSecret(TelegramNotifier.BotTokenSystemSecretKey))
                {
                    var botToken = TerminalPrompt.ReadSecretFromStdinOrTty("Telegram Bot Token: ");
                    vault.SetSystemSecret(TelegramNotifier.BotTokenSystemSecretKey, botToken);
                }

                policy.UpdateTelegramSettings(enabled: true, effectiveChat);
                audit.Append("cli-admin", "telegram.enable", AuditDecision.Allow, note: $"chatId={effectiveChat}");
                Console.WriteLine($"Telegram approvals ENABLED (chat ID: {effectiveChat}).");
                return 0;
            }

            case "disable":
            {
                var existing = policy.GetTelegramSettings();
                policy.UpdateTelegramSettings(enabled: false, existing.ChatId);
                audit.Append("cli-admin", "telegram.disable", AuditDecision.Allow);
                Console.WriteLine("Telegram approvals DISABLED.");
                return 0;
            }

            case "test":
            {
                var approvals = new ApprovalCoordinator();
                await using var tg = new TelegramNotifier(vault, policy, approvals, audit);
                var (ok, msg) = await tg.SendTestMessageAsync().ConfigureAwait(false);
                Console.WriteLine(ok ? $"OK: {msg}" : $"FAIL: {msg}");
                return ok ? 0 : 1;
            }

            default:
                return FailUsage($"Unknown telegram action '{action}'. Use status, enable, disable, or test.");
        }
    }

    private static int HandleProfileRotate(string[] args, string? globalDir)
    {
        string? name = null;
        var dir = globalDir;
        var json = false;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--dir")
            {
                dir = RequireValue(args, ref i, "--dir");
            }
            else if (args[i] == "--json")
            {
                json = true;
            }
            else if (args[i].StartsWith('-'))
            {
                return FailUsage($"Unknown option '{args[i]}' for 'hasp profile rotate'.");
            }
            else
            {
                name ??= args[i];
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Profile name is required: hasp profile rotate <name>");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        var (profile, rawToken) = policy.RotateProfileToken(name);
        audit.Append("cli-admin", "profile.rotate_token", AuditDecision.Allow, note: $"profile={profile.Name}");

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { profile, token = rawToken }, HaspJson.Indented));
            return 0;
        }

        Console.WriteLine($"Rotated token for profile '{profile.Name}'");
        Console.WriteLine($"  Token: {rawToken}");
        return 0;
    }

    private static int HandleProfileRm(string[] args, string? globalDir)
    {
        string? name = null;
        var dir = globalDir;
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--dir")
            {
                dir = RequireValue(args, ref i, "--dir");
            }
            else if (args[i].StartsWith('-'))
            {
                return FailUsage($"Unknown option '{args[i]}' for 'hasp profile rm'.");
            }
            else
            {
                name ??= args[i];
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Profile name is required: hasp profile rm <name>");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        if (!policy.DeleteProfile(name))
        {
            Console.Error.WriteLine($"Profile '{name}' not found.");
            return 1;
        }

        audit.Append("cli-admin", "profile.rm", AuditDecision.Allow, note: $"profile={name}");
        Console.WriteLine($"Deleted agent profile '{name}'.");
        return 0;
    }

    private static int HandleAudit(string[] args, string? globalDir)
    {
        if (args.Length > 0 && args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage:
                  hasp audit [tail] [--limit N] [--agent <name>] [--secret <name>] [--decision <d>] [--json] [--dir <path>]
                  hasp audit verify [--json] [--dir <path>]
                  hasp audit summary [--agent <name>] [--json] [--dir <path>]
                  hasp audit export --format json|csv [--out <file>] [--agent <name>] [--secret <name>] [--decision <d>] [--limit N] [--dir <path>]
                """);
            return 0;
        }

        var action = args.Length > 0 && !args[0].StartsWith('-') ? args[0].ToLowerInvariant() : "tail";
        var subArgs = args.Length > 0 && !args[0].StartsWith('-') ? args.Skip(1).ToArray() : args;

        return action switch
        {
            "tail" => HandleAuditTail(subArgs, globalDir),
            "verify" => HandleAuditVerify(subArgs, globalDir),
            "summary" => HandleAuditSummary(subArgs, globalDir),
            "export" => HandleAuditExport(subArgs, globalDir),
            _ => FailUsage($"Unknown audit action '{args[0]}'. Use tail, verify, summary, or export.")
        };
    }

    private static int HandleAuditTail(string[] args, string? globalDir)
    {
        var dir = globalDir;
        string? agent = null;
        string? secret = null;
        AuditDecision? decision = null;
        var limit = 20;
        var json = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--agent":
                    agent = RequireValue(args, ref i, "--agent");
                    break;
                case "--secret":
                    secret = RequireValue(args, ref i, "--secret");
                    break;
                case "--decision":
                    var dText = RequireValue(args, ref i, "--decision");
                    if (!Enum.TryParse<AuditDecision>(dText, ignoreCase: true, out var parsedDecision))
                    {
                        return FailUsage($"Invalid decision '{dText}'.");
                    }

                    decision = parsedDecision;
                    break;
                case "--limit":
                case "-n":
                    if (!int.TryParse(RequireValue(args, ref i, args[i]), out limit) || limit <= 0)
                    {
                        return FailUsage("--limit must be a positive integer.");
                    }

                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp audit tail'.");
            }
        }

        var audit = AgenticAuditLog.OpenInDirectory(TerminalPrompt.ResolveVaultDir(dir));
        var events = audit.Query(new AuditQueryFilter(agent, secret, decision, Limit: limit));

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(events, HaspJson.Indented));
            return 0;
        }

        if (events.Count == 0)
        {
            Console.WriteLine("(no audit events)");
            return 0;
        }

        Console.WriteLine($"{"SEQ",-6} {"TIMESTAMP",-22} {"AGENT",-14} {"ACTION",-14} {"DECISION",-14} {"SECRET",-18} {"HOST",-22} {"RED",-4} {"MS",-5}");
        foreach (var ev in events)
        {
            Console.WriteLine(
                $"{ev.Seq,-6} {ev.Timestamp.ToUniversalTime():yyyy-MM-dd HH:mm:ssZ}  {ev.AgentProfile,-14} {ev.Action,-14} {ev.Decision,-14} {ev.SecretName ?? "-",-18} {ev.TargetHost ?? "-",-22} {ev.RedactionsCount,-4} {ev.DurationMs,-5}");
        }

        return 0;
    }

    private static int HandleAuditVerify(string[] args, string? globalDir)
    {
        var dir = globalDir;
        var json = false;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp audit verify'.");
            }
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        AuditAnchor? anchor = null;
        try
        {
            if (!VaultStore.IsPassphraseProtected(vaultDir) &&
                File.Exists(Path.Combine(vaultDir, VaultStore.DefaultVaultFileName)) &&
                File.Exists(Path.Combine(vaultDir, VaultStore.DefaultKeyFileName)))
            {
                using var v = VaultStore.OpenWithKeyFile(vaultDir);
                anchor = v.GetAuditAnchor();
            }
        }
        catch
        {
            // Fall back to chain-only verification if vault keyfile isn't readable by this caller.
        }

        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);
        var result = audit.VerifyChain(anchor);

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(result, HaspJson.Indented));
            return result.IsValid ? 0 : 2;
        }

        if (result.IsValid)
        {
            Console.WriteLine($"OK: Audit hash chain verified ({result.TotalEvents} events, 0 breaks).");
            return 0;
        }

        Console.Error.WriteLine($"TAMPERED: Audit hash chain verification FAILED at sequence {result.FirstBrokenSeq} ({result.TotalEvents} valid events before break).");
        if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
        {
            Console.Error.WriteLine($"  Detail: {result.ErrorMessage}");
        }

        return 2;
    }

    private static int HandleAuditSummary(string[] args, string? globalDir)
    {
        var dir = globalDir;
        string? agent = null;
        var json = false;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--agent":
                    agent = RequireValue(args, ref i, "--agent");
                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp audit summary'.");
            }
        }

        var audit = AgenticAuditLog.OpenInDirectory(TerminalPrompt.ResolveVaultDir(dir));
        var summary = audit.BuildAgenticSummary(agent);

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(summary, HaspJson.Indented));
            return summary.ChainValid ? 0 : 2;
        }

        Console.WriteLine($"Audit Chain: {(summary.ChainValid ? "VERIFIED" : $"TAMPERED (seq {summary.FirstBrokenSeq})")}");
        Console.WriteLine($"Totals:      events={summary.TotalEvents} allowed={summary.TotalAllowed} denied={summary.TotalDenied} redactions={summary.TotalRedactions}");

        if (summary.PerAgent.Length > 0)
        {
            Console.WriteLine();
            Console.WriteLine($"{"AGENT",-16} {"TOTAL",-7} {"ALLOW",-7} {"DENY",-7} {"HOST",-6} {"SCOPE",-6} {"POLICY",-7} {"RATE",-6} {"REDACT",-7} {"AVG_MS"}");
            foreach (var a in summary.PerAgent)
            {
                Console.WriteLine(
                    $"{a.AgentProfile,-16} {a.TotalRequests,-7} {a.AllowedCount,-7} {a.DeniedCount,-7} {a.DenyHostCount,-6} {a.DenyScopeCount,-6} {a.DenyPolicyCount,-7} {a.DenyRateLimitCount,-6} {a.TotalRedactions,-7} {a.AvgDurationMs:0.##}");
            }
        }

        if (summary.Anomalies.Length > 0)
        {
            Console.WriteLine();
            Console.WriteLine("Anomalies:");
            foreach (var an in summary.Anomalies)
            {
                Console.WriteLine($"  [{an.Severity.ToUpperInvariant()}] {an.Code} ({an.AgentProfile}): {an.Description}");
            }
        }

        return summary.ChainValid ? 0 : 2;
    }

    private static int HandleAuditExport(string[] args, string? globalDir)
    {
        var dir = globalDir;
        var format = "json";
        string? outFile = null;
        string? agent = null;
        string? secret = null;
        AuditDecision? decision = null;
        int? limit = null;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--format":
                    format = RequireValue(args, ref i, "--format").ToLowerInvariant();
                    break;
                case "--out":
                    outFile = RequireValue(args, ref i, "--out");
                    break;
                case "--agent":
                    agent = RequireValue(args, ref i, "--agent");
                    break;
                case "--secret":
                    secret = RequireValue(args, ref i, "--secret");
                    break;
                case "--decision":
                    var dText = RequireValue(args, ref i, "--decision");
                    if (!Enum.TryParse<AuditDecision>(dText, ignoreCase: true, out var parsed))
                    {
                        return FailUsage($"Invalid decision '{dText}'.");
                    }

                    decision = parsed;
                    break;
                case "--limit":
                    if (!int.TryParse(RequireValue(args, ref i, "--limit"), out var l) || l <= 0)
                    {
                        return FailUsage("--limit must be a positive integer.");
                    }

                    limit = l;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp audit export'.");
            }
        }

        var audit = AgenticAuditLog.OpenInDirectory(TerminalPrompt.ResolveVaultDir(dir));
        var filter = new AuditQueryFilter(agent, secret, decision, Limit: limit);
        var content = format switch
        {
            "json" => audit.ExportJson(filter),
            "csv" => audit.ExportCsv(filter),
            _ => throw new ArgumentException($"Unsupported audit export format '{format}'. Use json or csv.")
        };

        if (string.IsNullOrWhiteSpace(outFile))
        {
            Console.Write(content);
        }
        else
        {
            HaspFileIo.WriteAllTextAtomic(outFile, content, ownerOnly: true);
            Console.WriteLine($"Exported audit log ({format}) to {Path.GetFullPath(outFile)}");
        }

        return 0;
    }

    private static int HandleExport(string[] args, string? globalDir)
    {
        if (args.Length > 0 && args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage: hasp export --out <file> [--format enc|env|json] [--scope <scope>] [--include-values] [--dir <path>]

                Default format is 'enc' (PBKDF2-SHA512 600k + AES-256-GCM .hasp.enc bundle).
                Plaintext .env export is strictly refused without explicit --include-values.
                JSON export defaults to metadata-only unless --include-values is passed.
                """);
            return 0;
        }

        var dir = globalDir;
        string? outFile = null;
        var format = "enc";
        string? scope = null;
        var includeValues = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--out":
                    outFile = RequireValue(args, ref i, "--out");
                    break;
                case "--format":
                    format = RequireValue(args, ref i, "--format").ToLowerInvariant();
                    break;
                case "--scope":
                    scope = RequireValue(args, ref i, "--scope");
                    break;
                case "--include-values":
                    includeValues = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp export'.");
            }
        }

        if (string.IsNullOrWhiteSpace(outFile))
        {
            return FailUsage("--out <file> is required.");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        switch (format)
        {
            case "enc":
            {
                var passphrase = TerminalPrompt.ReadPassphrase(
                    "Export bundle passphrase: ",
                    confirm: true,
                    "HASP_EXPORT_PASSPHRASE",
                    "HASP_PASSPHRASE");
                VaultExporter.ExportEncryptedToFile(vault, outFile, passphrase, scope);
                audit.Append("cli-admin", "vault.export", AuditDecision.Allow, note: $"format=enc scope={scope ?? "all"}");
                Console.WriteLine($"Exported encrypted vault bundle to {Path.GetFullPath(outFile)}");
                return 0;
            }

            case "env":
            {
                if (!includeValues)
                {
                    Console.Error.WriteLine("Error: Refusing plaintext .env export without explicit --include-values. Use --format enc for encrypted backups.");
                    return 1;
                }

                var envContent = VaultExporter.ExportDotEnv(vault, includeValues: true, scope);
                HaspFileIo.WriteAllTextAtomic(outFile, envContent, ownerOnly: true);
                audit.Append("cli-admin", "vault.export", AuditDecision.Allow, note: $"format=env includeValues=true scope={scope ?? "all"}");
                Console.WriteLine($"Exported plaintext .env to {Path.GetFullPath(outFile)} (mode 0600)");
                return 0;
            }

            case "json":
            {
                var jsonContent = VaultExporter.ExportJson(vault, includeValues, scope);
                HaspFileIo.WriteAllTextAtomic(outFile, jsonContent, ownerOnly: true);
                audit.Append("cli-admin", "vault.export", AuditDecision.Allow, note: $"format=json includeValues={includeValues} scope={scope ?? "all"}");
                Console.WriteLine(includeValues
                    ? $"Exported plaintext JSON to {Path.GetFullPath(outFile)} (mode 0600)"
                    : $"Exported metadata-only JSON (no secret values) to {Path.GetFullPath(outFile)} (mode 0600)");
                return 0;
            }

            default:
                return FailUsage($"Unsupported export format '{format}'. Use enc, env, or json.");
        }
    }

    private static int HandleImport(string[] args, string? globalDir)
    {
        if (args.Length > 0 && args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage: hasp import --in <file> [--overwrite|--skip-existing] [--json] [--dir <path>]

                Decrypts and imports a portable .hasp.enc bundle into the vault.
                """);
            return 0;
        }

        var dir = globalDir;
        string? inFile = null;
        var overwrite = false;
        var json = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir":
                    dir = RequireValue(args, ref i, "--dir");
                    break;
                case "--in":
                    inFile = RequireValue(args, ref i, "--in");
                    break;
                case "--overwrite":
                    overwrite = true;
                    break;
                case "--skip-existing":
                    overwrite = false;
                    break;
                case "--json":
                    json = true;
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp import'.");
            }
        }

        if (string.IsNullOrWhiteSpace(inFile))
        {
            return FailUsage("--in <file> is required.");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        var passphrase = TerminalPrompt.ReadPassphrase(
            "Export bundle passphrase: ",
            confirm: false,
            "HASP_IMPORT_PASSPHRASE",
            "HASP_EXPORT_PASSPHRASE",
            "HASP_PASSPHRASE");

        var result = VaultExporter.ImportEncryptedFromFile(vault, inFile, passphrase, overwriteExisting: overwrite);
        audit.Append("cli-admin", "vault.import", AuditDecision.Allow, note: $"imported={result.ImportedCount} skipped={result.SkippedCount} overwritten={result.OverwrittenCount}");

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(result, HaspJson.Indented));
            return 0;
        }

        Console.WriteLine($"Import complete: imported={result.ImportedCount}, overwritten={result.OverwrittenCount}, skipped={result.SkippedCount}");
        return 0;
    }

    private static async Task<int> HandleRunAsync(string[] args, string? globalDir)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            Console.WriteLine("""
                Usage: hasp run [options] -- <command> [args...]

                Runs a local command on THIS machine using secrets leased blindly from haspd
                (over HTTPS, local Unix socket, or local vault dir). Secret values are injected
                strictly into the child process environment or ephemeral 0600 RAM files and are
                redacted from stdout/stderr before printing.

                Options:
                  --secret <s1,s2>       Secret handle(s) to inject as environment variables (repeatable)
                  --file-secret <s1,s2>  Secret handle(s) to materialize as ephemeral 0600 RAM files
                                         (use {{file:NAME}} in command args or $<VAR>_FILE in env)
                  --url <https://...>    Remote Hasp URL (defaults to HASP_URL env var)
                  --socket <path>        Local haspd Unix socket (defaults to HASP_SOCKET)
                  --dir <path>           Direct local vault directory
                  --reason <text>        Optional reason shown on human approval prompts
                  --timeout <seconds>    Timeout in seconds (1..120, default 30)
                  --cwd <dir>            Working directory for the command
                  --json                 Output structured BrokerExecResponse JSON

                Examples:
                  hasp run --secret sql_user,sql_pwd -- sqlcmd -S sql.office -Q "SELECT 1"
                  hasp run --file-secret homelab_ssh_key -- ssh -i {{file:homelab_ssh_key}} user@host docker ps
                """);
            return 0;
        }

        string? remoteUrl = null;
        string? socketPath = null;
        string? explicitDir = globalDir;
        string? reason = null;
        string? cwd = null;
        int? timeoutSeconds = null;
        var json = false;
        var envSecrets = new List<string>();
        var fileSecrets = new List<string>();
        string? command = null;
        var cmdArgs = new List<string>();

        var parsingOptions = true;
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (parsingOptions)
            {
                if (arg == "--")
                {
                    parsingOptions = false;
                    continue;
                }

                switch (arg)
                {
                    case "--secret":
                    case "--secrets":
                    case "-s":
                        envSecrets.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                        continue;
                    case "--file-secret":
                    case "--file-secrets":
                    case "-f":
                        fileSecrets.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
                        continue;
                    case "--url":
                        remoteUrl = RequireValue(args, ref i, "--url");
                        continue;
                    case "--socket":
                        socketPath = RequireValue(args, ref i, "--socket");
                        continue;
                    case "--dir":
                        explicitDir = RequireValue(args, ref i, "--dir");
                        continue;
                    case "--reason":
                        reason = RequireValue(args, ref i, "--reason");
                        continue;
                    case "--cwd":
                        cwd = RequireValue(args, ref i, "--cwd");
                        continue;
                    case "--timeout":
                        if (!int.TryParse(RequireValue(args, ref i, "--timeout"), out var t) || t < 1 || t > IpcProtocol.MaxExecTimeoutSeconds)
                        {
                            return FailUsage($"--timeout must be an integer between 1 and {IpcProtocol.MaxExecTimeoutSeconds}.");
                        }

                        timeoutSeconds = t;
                        continue;
                    case "--json":
                        json = true;
                        continue;
                    default:
                        if (arg.StartsWith('-'))
                        {
                            return FailUsage($"Unknown option '{arg}' for 'hasp run'. Separate command flags with '--'.");
                        }

                        parsingOptions = false;
                        command = arg;
                        continue;
                }
            }

            if (command is null)
            {
                command = arg;
            }
            else
            {
                cmdArgs.Add(arg);
            }
        }

        if (string.IsNullOrWhiteSpace(command))
        {
            return FailUsage("A command is required after '--': hasp run --secret <name> -- <command> [args...]");
        }

        var token = Environment.GetEnvironmentVariable("HASP_TOKEN");
        if (string.IsNullOrWhiteSpace(token))
        {
            token = Environment.GetEnvironmentVariable("VAULT_TOKEN");
        }

        var execReq = new BrokerLocalExecRequest(
            Command: command,
            Args: cmdArgs.ToArray(),
            Secrets: envSecrets.ToArray(),
            FileSecrets: fileSecrets.ToArray(),
            TimeoutSeconds: timeoutSeconds,
            WorkingDirectory: cwd,
            Reason: reason);

        LocalBlindRunner.ValidateRequest(execReq);

        var leaseReq = new BrokerLocalExecLeaseRequest(
            Command: execReq.Command,
            Secrets: execReq.Secrets,
            FileSecrets: execReq.FileSecrets,
            Reason: execReq.Reason);

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        BrokerLocalExecLeaseResponse? lease;
        IpcError? leaseError = null;

        remoteUrl ??= Environment.GetEnvironmentVariable("HASP_URL");
        if (!string.IsNullOrWhiteSpace(remoteUrl) && string.IsNullOrWhiteSpace(socketPath) && string.IsNullOrWhiteSpace(explicitDir))
        {
            var cfId = Environment.GetEnvironmentVariable("HASP_CF_ACCESS_CLIENT_ID")
                ?? Environment.GetEnvironmentVariable("CF_ACCESS_CLIENT_ID");
            var cfSecret = Environment.GetEnvironmentVariable("HASP_CF_ACCESS_CLIENT_SECRET")
                ?? Environment.GetEnvironmentVariable("CF_ACCESS_CLIENT_SECRET");
            using var remoteClient = new RemoteBrokerClient(remoteUrl, cfId, cfSecret);
            var resp = await remoteClient.SendAsync("local_exec_lease", leaseReq, token, cancellationToken: cts.Token).ConfigureAwait(false);
            if (!resp.Ok)
            {
                lease = null;
                leaseError = resp.Error ?? new IpcError("remote_error", "Remote broker denied local_exec_lease.");
            }
            else
            {
                lease = resp.Result.HasValue
                    ? resp.Result.Value.Deserialize<BrokerLocalExecLeaseResponse>(HaspJson.Compact)
                    : null;
            }
        }
        else if (!string.IsNullOrWhiteSpace(explicitDir) && string.IsNullOrWhiteSpace(socketPath))
        {
            var vaultDir = TerminalPrompt.ResolveVaultDir(explicitDir);
            using var vault = TerminalPrompt.OpenVault(vaultDir);
            var policy = PolicyEngine.LoadOrCreate(vaultDir);
            var audit = AgenticAuditLog.OpenAnchored(vaultDir, vault);
            var broker = new BrokerService(vault, policy, audit);
            var res = await broker.LocalExecLeaseAsync(token, leaseReq, cts.Token).ConfigureAwait(false);
            lease = res.Ok ? res.Value : null;
            leaseError = res.Ok ? null : new IpcError(res.ErrorCode ?? "denied", res.ErrorMessage ?? "Lease denied.", res.Decision);
        }
        else
        {
            socketPath ??= Environment.GetEnvironmentVariable("HASP_SOCKET");
            const string defaultSocket = "/run/hasp/hasp.sock";
            if (string.IsNullOrWhiteSpace(socketPath) && Path.Exists(defaultSocket))
            {
                socketPath = defaultSocket;
            }

            if (!string.IsNullOrWhiteSpace(socketPath))
            {
                var client = new UnixSocketClient(socketPath);
                var resp = await client.SendAsync("local_exec_lease", leaseReq, token, cancellationToken: cts.Token).ConfigureAwait(false);
                if (!resp.Ok)
                {
                    lease = null;
                    leaseError = resp.Error ?? new IpcError("broker_error", "Daemon denied local_exec_lease.");
                }
                else
                {
                    lease = resp.Result.HasValue
                        ? resp.Result.Value.Deserialize<BrokerLocalExecLeaseResponse>(HaspJson.Compact)
                        : null;
                }
            }
            else
            {
                var fallbackDir = TerminalPrompt.ResolveVaultDir(null);
                using var vault = TerminalPrompt.OpenVault(fallbackDir);
                var policy = PolicyEngine.LoadOrCreate(fallbackDir);
                var audit = AgenticAuditLog.OpenAnchored(fallbackDir, vault);
                var broker = new BrokerService(vault, policy, audit);
                var res = await broker.LocalExecLeaseAsync(token, leaseReq, cts.Token).ConfigureAwait(false);
                lease = res.Ok ? res.Value : null;
                leaseError = res.Ok ? null : new IpcError(res.ErrorCode ?? "denied", res.ErrorMessage ?? "Lease denied.", res.Decision);
            }
        }

        if (lease is null)
        {
            Console.Error.WriteLine($"Error ({leaseError?.Code ?? "denied"}): {leaseError?.Message ?? "Failed to obtain local execution lease."}");
            return 1;
        }

        var result = await LocalBlindRunner.ExecuteAsync(execReq, lease, cts.Token).ConfigureAwait(false);
        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(result, HaspJson.Indented));
            return result.ExitCode;
        }

        if (!string.IsNullOrEmpty(result.Stdout))
        {
            Console.Out.Write(result.Stdout);
        }

        if (!string.IsNullOrEmpty(result.Stderr))
        {
            Console.Error.Write(result.Stderr);
        }

        return result.ExitCode;
    }

    private static async Task<int> HandleMcpAsync(string[] args, string? globalDir)
    {
        string? socketPath = null;
        string? remoteUrl = null;
        string? explicitDir = globalDir;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h":
                case "--help":
                    Console.WriteLine("""
                        Usage: hasp mcp [--url <https://...> | --socket <path> | --dir <path>]

                        Runs an MCP JSON-RPC 2.0 stdio server (protocolVersion: "2024-11-05").
                        Reads HASP_TOKEN (or VAULT_TOKEN) from environment — never logged.
                        For remote home-hosted access (e.g. via Cloudflare Tunnel + Access), set:
                          HASP_URL=https://hasp.example.com
                          HASP_CF_ACCESS_CLIENT_ID=...     (optional Cloudflare Access Service Token)
                          HASP_CF_ACCESS_CLIENT_SECRET=... (optional Cloudflare Access Service Token)
                        Exposes: hasp_list, hasp_http, hasp_exec, hasp_local_exec, hasp_get, hasp_request_secret, hasp_audit_summary.
                        """);
                    return 0;
                case "--url":
                    remoteUrl = RequireValue(args, ref i, "--url");
                    break;
                case "--socket":
                    socketPath = RequireValue(args, ref i, "--socket");
                    break;
                case "--dir":
                    explicitDir = RequireValue(args, ref i, "--dir");
                    break;
                default:
                    return FailUsage($"Unknown option '{args[i]}' for 'hasp mcp'.");
            }
        }

        var token = Environment.GetEnvironmentVariable("HASP_TOKEN");
        if (string.IsNullOrWhiteSpace(token))
        {
            token = Environment.GetEnvironmentVariable("VAULT_TOKEN");
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();

        // Remote HTTPS broker mode if --url or HASP_URL is provided.
        remoteUrl ??= Environment.GetEnvironmentVariable("HASP_URL");
        if (!string.IsNullOrWhiteSpace(remoteUrl) && string.IsNullOrWhiteSpace(socketPath) && string.IsNullOrWhiteSpace(explicitDir))
        {
            var cfId = Environment.GetEnvironmentVariable("HASP_CF_ACCESS_CLIENT_ID")
                ?? Environment.GetEnvironmentVariable("CF_ACCESS_CLIENT_ID");
            var cfSecret = Environment.GetEnvironmentVariable("HASP_CF_ACCESS_CLIENT_SECRET")
                ?? Environment.GetEnvironmentVariable("CF_ACCESS_CLIENT_SECRET");
            using var remoteClient = new RemoteBrokerClient(remoteUrl, cfId, cfSecret);
            var server = new McpStdioServer(remoteClient, token);
            await server.RunAsync(stdin, stdout, cts.Token).ConfigureAwait(false);
            return 0;
        }

        // Direct local vault mode if --dir was explicitly given and --socket was not.
        if (!string.IsNullOrWhiteSpace(explicitDir) && string.IsNullOrWhiteSpace(socketPath))
        {
            var vaultDir = TerminalPrompt.ResolveVaultDir(explicitDir);
            using var vault = TerminalPrompt.OpenVault(vaultDir);
            var policy = PolicyEngine.LoadOrCreate(vaultDir);
            var audit = AgenticAuditLog.OpenAnchored(vaultDir, vault);
            var broker = new BrokerService(vault, policy, audit);
            var server = new McpStdioServer(broker, token);
            await server.RunAsync(stdin, stdout, cts.Token).ConfigureAwait(false);
            return 0;
        }

        // Socket mode if --socket or HASP_SOCKET is provided.
        socketPath ??= Environment.GetEnvironmentVariable("HASP_SOCKET");
        if (!string.IsNullOrWhiteSpace(socketPath))
        {
            var client = new UnixSocketClient(socketPath);
            var server = new McpStdioServer(client, token);
            await server.RunAsync(stdin, stdout, cts.Token).ConfigureAwait(false);
            return 0;
        }

        // Default fallback: if /run/hasp/hasp.sock exists use it, otherwise direct local default vault dir.
        const string defaultSocket = "/run/hasp/hasp.sock";
        if (Path.Exists(defaultSocket))
        {
            var client = new UnixSocketClient(defaultSocket);
            var server = new McpStdioServer(client, token);
            await server.RunAsync(stdin, stdout, cts.Token).ConfigureAwait(false);
            return 0;
        }

        var fallbackDir = TerminalPrompt.ResolveVaultDir(null);
        using (var vault = TerminalPrompt.OpenVault(fallbackDir))
        {
            var policy = PolicyEngine.LoadOrCreate(fallbackDir);
            var audit = AgenticAuditLog.OpenInDirectory(fallbackDir);
            var broker = new BrokerService(vault, policy, audit);
            var server = new McpStdioServer(broker, token);
            await server.RunAsync(stdin, stdout, cts.Token).ConfigureAwait(false);
        }

        return 0;
    }

    private static string RequireValue(string[] args, ref int index, string flag)
    {
        if (index + 1 >= args.Length)
        {
            throw new ArgumentException($"Option '{flag}' requires a value.");
        }

        return args[++index];
    }

    private static IEnumerable<string> SplitCsv(string raw) =>
        raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static int FailUsage(string message)
    {
        Console.Error.WriteLine($"Error: {message}");
        return 1;
    }

    private static int PrintVersion()
    {
        Console.WriteLine($"hasp {Version}");
        return 0;
    }

    private static int PrintRootHelpAndExit()
    {
        PrintRootHelp();
        return 0;
    }

    private static void PrintRootHelp()
    {
        Console.WriteLine($"""
            hasp {Version} — Blind secret broker for AI agents

            Usage:
              hasp [--dir <path>] <command> [options]

            Commands:
              init       Initialize encrypted vault + master key (0600) + default policy
              set        Store local secret or link a Bitwarden item (--backend local|bitwarden)
              list       List secret metadata (never prints secret values)
              rotate     Rotate a local secret's value safely and increment rotation count
              rm         Remove a secret from the vault
              profile    Manage scoped agent profiles and tokens (add, list, revoke, rotate, rm)
              admin      Configure Web Console Master Password (set-password, clear-password, status)
              revoke     Emergency killswitch: 'hasp revoke --all' revokes every active agent token
              bitwarden  Configure Bitwarden Free CLI integration (status, session, sync)
              telegram   Optional approval notifications via Telegram (status, enable, disable, test)
              audit      Inspect, verify, summarize, or export the hash-chained audit log
              export     Export encrypted .hasp.enc backup, metadata JSON, or opt-in .env
              import     Import an encrypted .hasp.enc backup bundle
              run        Run a local command with blind secret env + ephemeral 0600 RAM file injection
              mcp        Run MCP JSON-RPC 2.0 stdio server (local Unix socket or remote HTTPS)

            Run 'hasp <command> --help' for detailed command options.
            """);
    }
}
