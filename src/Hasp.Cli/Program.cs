using System.Text.Json;
using Hasp.Cli;
using Hasp.Core;
using Hasp.Daemon;

return await HaspCliApp.RunAsync(args);

public static class HaspCliApp
{
    public const string Version = "0.1.0";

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
                "audit" => HandleAudit(subArgs, globalDir),
                "export" => HandleExport(subArgs, globalDir),
                "import" => HandleImport(subArgs, globalDir),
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

                Reads the secret value securely from stdin or a hidden TTY prompt.
                Secret values are never accepted as CLI flags.

                Options:
                  --scopes <s1,s2>     Comma-separated scopes (default: shared)
                  --hosts <h1,h2>      Comma-separated allowed_hosts patterns (e.g. api.example.internal,*.example.internal)
                  --desc <text>        Human description
                  --env <VAR_NAME>     Environment variable name used for hasp_exec / .env export
                  --tags <t1,t2>       Comma-separated tags
                  --allow-raw-read     Explicitly allow raw read if profile also permits it (default: false)
                  --dir <path>         Vault directory
                """);
            return 0;
        }

        string? name = null;
        var dir = globalDir;
        var scopes = new List<string>();
        var hosts = new List<string>();
        var tags = new List<string>();
        var description = "";
        string? envVar = null;
        var allowRawRead = false;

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
                case "--hosts":
                case "--host":
                case "--allowed-hosts":
                    hosts.AddRange(SplitCsv(RequireValue(args, ref i, arg)));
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

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        using var vault = TerminalPrompt.OpenVault(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        var secretValue = TerminalPrompt.ReadSecretFromStdinOrTty($"Secret value for '{name}': ");
        var meta = vault.SetSecret(
            name: name,
            value: secretValue,
            description: description,
            scopes: scopes.Count == 0 ? null : scopes,
            allowedHosts: hosts,
            allowRawRead: allowRawRead,
            envVarName: envVar,
            tags: tags);

        audit.Append("cli-admin", "secret.set", AuditDecision.Allow, secretName: meta.Name, note: $"scopes={string.Join(",", meta.Scopes)}");

        Console.WriteLine($"Stored secret '{meta.Name}' (scopes: {string.Join(", ", meta.Scopes)}; hosts: {(meta.AllowedHosts.Length == 0 ? "none" : string.Join(", ", meta.AllowedHosts))}; raw-read: {(meta.AllowRawRead ? "yes" : "no")}; rotations: {meta.RotationCount})");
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

        Console.WriteLine($"{"NAME",-24} {"SCOPES",-18} {"ALLOWED HOSTS",-28} {"RAW",-5} {"ROT",-4} DESCRIPTION");
        foreach (var item in items)
        {
            var scopesText = string.Join(",", item.Scopes);
            var hostsText = item.AllowedHosts.Length == 0 ? "-" : string.Join(",", item.AllowedHosts);
            Console.WriteLine($"{item.Name,-24} {scopesText,-18} {hostsText,-28} {(item.AllowRawRead ? "yes" : "no"),-5} {item.RotationCount,-4} {item.Description}");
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
        var allowRawRead = false;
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

        var (profile, rawToken) = policy.CreateProfile(name, scopes, allowHttp, allowExec, allowRawRead, rpm);
        audit.Append("cli-admin", "profile.add", AuditDecision.Allow, note: $"profile={profile.Name} scopes={string.Join(",", profile.Scopes)}");

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { profile, token = rawToken }, HaspJson.Indented));
            return 0;
        }

        Console.WriteLine($"Created agent profile '{profile.Name}'");
        Console.WriteLine($"  Scopes: {string.Join(", ", profile.Scopes)}");
        Console.WriteLine($"  Perms:  http={(profile.AllowHttp ? "yes" : "no")} exec={(profile.AllowExec ? "yes" : "no")} raw-read={(profile.AllowRawRead ? "yes" : "no")} rpm={profile.MaxRequestsPerMinute}");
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

        Console.WriteLine($"{"NAME",-16} {"PREFIX",-14} {"SCOPES",-20} {"HTTP",-5} {"EXEC",-5} {"RAW",-5} {"RPM",-5} STATUS");
        foreach (var p in profiles)
        {
            Console.WriteLine(
                $"{p.Name,-16} {p.TokenPrefix,-14} {string.Join(",", p.Scopes),-20} {(p.AllowHttp ? "yes" : "no"),-5} {(p.AllowExec ? "yes" : "no"),-5} {(p.AllowRawRead ? "yes" : "no"),-5} {p.MaxRequestsPerMinute,-5} {(p.Revoked ? "revoked" : "active")}");
        }

        return 0;
    }

    private static int HandleProfileRevoke(string[] args, string? globalDir)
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
                return FailUsage($"Unknown option '{args[i]}' for 'hasp profile revoke'.");
            }
            else
            {
                name ??= args[i];
            }
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            return FailUsage("Profile name is required: hasp profile revoke <name>");
        }

        var vaultDir = TerminalPrompt.ResolveVaultDir(dir);
        var policy = PolicyEngine.LoadOrCreate(vaultDir);
        var audit = AgenticAuditLog.OpenInDirectory(vaultDir);

        if (!policy.RevokeProfile(name))
        {
            Console.Error.WriteLine($"Profile '{name}' not found.");
            return 1;
        }

        audit.Append("cli-admin", "profile.revoke", AuditDecision.Allow, note: $"profile={name}");
        Console.WriteLine($"Revoked agent profile '{name}'.");
        return 0;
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

        var audit = AgenticAuditLog.OpenInDirectory(TerminalPrompt.ResolveVaultDir(dir));
        var result = audit.VerifyChain();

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

    private static async Task<int> HandleMcpAsync(string[] args, string? globalDir)
    {
        string? socketPath = null;
        string? explicitDir = globalDir;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-h":
                case "--help":
                    Console.WriteLine("""
                        Usage: hasp mcp [--socket <path> | --dir <path>]

                        Runs an MCP JSON-RPC 2.0 stdio server (protocolVersion: "2024-11-05").
                        Reads HASP_TOKEN (or VAULT_TOKEN) from environment — never logged.
                        Exposes: hasp_list, hasp_http, hasp_exec, hasp_get, hasp_audit_summary.
                        """);
                    return 0;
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

        // Direct local vault mode if --dir was explicitly given and --socket was not.
        if (!string.IsNullOrWhiteSpace(explicitDir) && string.IsNullOrWhiteSpace(socketPath))
        {
            var vaultDir = TerminalPrompt.ResolveVaultDir(explicitDir);
            using var vault = TerminalPrompt.OpenVault(vaultDir);
            var policy = PolicyEngine.LoadOrCreate(vaultDir);
            var audit = AgenticAuditLog.OpenInDirectory(vaultDir);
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
              set        Store or update a secret (value read from stdin or hidden TTY)
              list       List secret metadata (never prints secret values)
              rotate     Rotate a secret's value safely and increment rotation count
              rm         Remove a secret from the vault
              profile    Manage scoped agent profiles and tokens (add, list, revoke, rotate, rm)
              audit      Inspect, verify, summarize, or export the hash-chained audit log
              export     Export encrypted .hasp.enc backup, metadata JSON, or opt-in .env
              import     Import an encrypted .hasp.enc backup bundle
              mcp        Run the MCP JSON-RPC 2.0 stdio server for AI agents

            Run 'hasp <command> --help' for detailed command options.
            """);
    }
}
