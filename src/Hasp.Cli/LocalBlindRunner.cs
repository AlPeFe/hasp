using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Hasp.Core;
using Hasp.Daemon;

namespace Hasp.Cli;

/// <summary>
/// Client-side blind subprocess runner for <c>hasp run</c> and MCP <c>hasp_local_exec</c>.
/// Executes a local command on the caller's machine (for example an office workstation
/// talking to an internal SQL Server or SSH host) using secrets leased over HTTPS from a
/// home-hosted <c>haspd</c>, without ever returning secret values to an LLM or writing them
/// to persistent disk.
/// </summary>
public static partial class LocalBlindRunner
{
    private static readonly string[] StrippedChildEnvVars =
    [
        "HASP_TOKEN",
        "VAULT_TOKEN",
        "HASP_ADMIN_TOKEN",
        "HASP_PASSPHRASE",
        "HASP_EXPORT_PASSPHRASE",
        "HASP_IMPORT_PASSPHRASE",
        "BW_SESSION",
        "HASP_CF_ACCESS_CLIENT_SECRET",
        "CF_ACCESS_CLIENT_SECRET"
    ];

    [GeneratedRegex(@"\{\{secret:[^}]*\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex AnySecretPlaceholderRegex();

    [GeneratedRegex(@"\{\{file:([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex FilePlaceholderRegex();

    [GeneratedRegex(@"\{\{file:[^}]*\}\}", RegexOptions.CultureInvariant)]
    private static partial Regex AnyFilePlaceholderRegex();

    public static void ValidateRequest(BrokerLocalExecRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.Command) || request.Command.Contains('\0'))
        {
            throw new ArgumentException("A valid command executable is required.", nameof(request));
        }

        var rawArgs = request.Args ?? [];
        var declaredFileNames = new HashSet<string>(
            (request.FileSecrets ?? []).Where(static s => !string.IsNullOrWhiteSpace(s)).Select(static s => s.Trim()),
            StringComparer.Ordinal);

        foreach (var arg in rawArgs)
        {
            if (arg is null || arg.Contains('\0'))
            {
                throw new ArgumentException("Command arguments must not be null or contain NUL bytes.");
            }

            if (AnySecretPlaceholderRegex().IsMatch(arg))
            {
                throw new ArgumentException(
                    "Raw {{secret:...}} placeholders are forbidden in command arguments. Use environment injection ('secrets') or ephemeral 0600 files ('fileSecrets' + '{{file:NAME}}').");
            }

            if (arg.Contains("{{file:", StringComparison.Ordinal))
            {
                var allFileMatches = AnyFilePlaceholderRegex().Matches(arg);
                if (allFileMatches.Count == 0)
                {
                    throw new ArgumentException("Malformed {{file:...}} placeholder in command arguments.");
                }

                foreach (Match m in allFileMatches)
                {
                    var valid = FilePlaceholderRegex().Match(m.Value);
                    if (!valid.Success || valid.Length != m.Value.Length)
                    {
                        throw new ArgumentException($"Malformed file placeholder '{m.Value}' in command arguments.");
                    }

                    var targetName = valid.Groups[1].Value;
                    if (!declaredFileNames.Contains(targetName))
                    {
                        throw new ArgumentException(
                            $"Placeholder '{{{{file:{targetName}}}}}' references a secret not listed in 'fileSecrets'.");
                    }
                }

                var stripped = FilePlaceholderRegex().Replace(arg, string.Empty);
                if (stripped.Contains("{{file:", StringComparison.Ordinal))
                {
                    throw new ArgumentException("Malformed unclosed {{file:...}} placeholder in command arguments.");
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(request.WorkingDirectory) && !Directory.Exists(request.WorkingDirectory))
        {
            throw new ArgumentException("Specified working directory does not exist.");
        }
    }

    public static async Task<BrokerExecResponse> ExecuteAsync(
        BrokerLocalExecRequest request,
        BrokerLocalExecLeaseResponse lease,
        CancellationToken cancellationToken = default)
    {
        ValidateRequest(request);
        ArgumentNullException.ThrowIfNull(lease);

        var rawArgs = request.Args ?? [];
        var leasedFileNames = new HashSet<string>(
            (lease.FileSecrets ?? []).Select(static f => f.Name),
            StringComparer.Ordinal);

        foreach (var arg in rawArgs)
        {
            if (arg.Contains("{{file:", StringComparison.Ordinal))
            {
                foreach (Match m in FilePlaceholderRegex().Matches(arg))
                {
                    var targetName = m.Groups[1].Value;
                    if (!leasedFileNames.Contains(targetName))
                    {
                        throw new ArgumentException(
                            $"Placeholder '{{{{file:{targetName}}}}}' was not granted in the broker lease.");
                    }
                }
            }
        }

        var envSecrets = lease.EnvSecrets ?? [];
        var fileSecrets = lease.FileSecrets ?? [];
        var allSecretValues = envSecrets
            .Select(static s => s.Value)
            .Concat(fileSecrets.Select(static s => s.Value))
            .Where(static v => !string.IsNullOrEmpty(v))
            .ToArray();

        var redactor = new SecretRedactor(allSecretValues);
        var sw = Stopwatch.StartNew();

        string? ephemeralDir = null;
        var createdFiles = new List<string>(fileSecrets.Length);
        var filePathByName = new Dictionary<string, string>(StringComparer.Ordinal);

        try
        {
            if (fileSecrets.Length > 0)
            {
                ephemeralDir = CreateEphemeralSecretDirectory();
                foreach (var item in fileSecrets)
                {
                    var safeName = SanitizeFileToken(item.Name);
                    var filePath = Path.Combine(ephemeralDir, safeName);
                    WriteEphemeralSecretFile(filePath, item.Value);
                    createdFiles.Add(filePath);
                    filePathByName[item.Name] = filePath;
                }
            }

            var timeoutSeconds = Math.Clamp(
                request.TimeoutSeconds ?? IpcProtocol.DefaultExecTimeoutSeconds,
                1,
                IpcProtocol.MaxExecTimeoutSeconds);

            var psi = new ProcessStartInfo
            {
                FileName = request.Command,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            if (!string.IsNullOrWhiteSpace(request.WorkingDirectory))
            {
                psi.WorkingDirectory = request.WorkingDirectory;
            }

            foreach (var arg in rawArgs)
            {
                var expanded = filePathByName.Count > 0 && arg.Contains("{{file:", StringComparison.Ordinal)
                    ? FilePlaceholderRegex().Replace(arg, m => filePathByName[m.Groups[1].Value])
                    : arg;
                psi.ArgumentList.Add(expanded);
            }

            foreach (var sensitiveEnv in StrippedChildEnvVars)
            {
                psi.Environment.Remove(sensitiveEnv);
            }

            foreach (var item in envSecrets)
            {
                psi.Environment[item.EnvVarName] = item.Value;
            }

            foreach (var item in fileSecrets)
            {
                psi.Environment[item.EnvVarName] = filePathByName[item.Name];
            }

            using var process = new Process { StartInfo = psi };
            if (!process.Start())
            {
                throw new InvalidOperationException($"Failed to start local process '{Path.GetFileName(request.Command)}'.");
            }

            process.StandardInput.Close();

            var stdoutTask = ReadStreamBoundedAsync(
                process.StandardOutput.BaseStream,
                IpcProtocol.MaxExecOutputBytes,
                drainOnTruncate: true,
                CancellationToken.None);
            var stderrTask = ReadStreamBoundedAsync(
                process.StandardError.BaseStream,
                IpcProtocol.MaxExecOutputBytes,
                drainOnTruncate: true,
                CancellationToken.None);

            var timedOut = false;
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));

            try
            {
                await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                timedOut = true;
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Process may have exited concurrently.
                }

                try
                {
                    await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort wait after kill.
                }
            }

            var (rawStdout, stdoutTruncated) = await stdoutTask.ConfigureAwait(false);
            var (rawStderr, stderrTruncated) = await stderrTask.ConfigureAwait(false);

            var stdoutRedaction = redactor.Redact(rawStdout);
            var stderrRedaction = redactor.Redact(rawStderr);
            var totalRedactions = stdoutRedaction.RedactionsCount + stderrRedaction.RedactionsCount;
            var exitCode = timedOut ? -1 : process.ExitCode;

            sw.Stop();
            return new BrokerExecResponse(
                ExitCode: exitCode,
                Stdout: stdoutRedaction.RedactedText,
                Stderr: stderrRedaction.RedactedText,
                Redactions: totalRedactions,
                DurationMs: sw.ElapsedMilliseconds,
                TimedOut: timedOut,
                Truncated: stdoutTruncated || stderrTruncated);
        }
        finally
        {
            foreach (var filePath in createdFiles)
            {
                ShredAndDeleteFile(filePath);
            }

            if (!string.IsNullOrEmpty(ephemeralDir))
            {
                try
                {
                    if (Directory.Exists(ephemeralDir))
                    {
                        Directory.Delete(ephemeralDir, recursive: true);
                    }
                }
                catch
                {
                    // Best-effort cleanup of ephemeral directory.
                }
            }
        }
    }

    private static string CreateEphemeralSecretDirectory()
    {
        var suffix = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12));
        var dirName = $"hasp-run-{suffix}";

        // Prefer RAM-backed tmpfs (/dev/shm) on Linux so file secrets never touch persistent storage.
        string baseDir = Path.GetTempPath();
        if (OperatingSystem.IsLinux() && Directory.Exists("/dev/shm"))
        {
            var probe = Path.Combine("/dev/shm", dirName);
            try
            {
                Directory.CreateDirectory(
                    probe,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                File.SetUnixFileMode(
                    probe,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                return probe;
            }
            catch
            {
                // Fall back to system temp directory if /dev/shm is read-only or unavailable.
            }
        }

        var path = Path.Combine(baseDir, dirName);
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
        }
        else
        {
            Directory.CreateDirectory(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            File.SetUnixFileMode(
                path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return path;
    }

    private static void WriteEphemeralSecretFile(string filePath, string value)
    {
        // OpenSSH and several TLS tools require a trailing newline on PEM/key files.
        var textToWrite = value.StartsWith("-----BEGIN ", StringComparison.Ordinal) && !value.EndsWith('\n')
            ? value + "\n"
            : value;

        var bytes = Encoding.UTF8.GetBytes(textToWrite);
        try
        {
            var opts = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None
            };

            if (!OperatingSystem.IsWindows())
            {
                opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using var fs = new FileStream(filePath, opts);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static void ShredAndDeleteFile(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
            {
                var len = new FileInfo(filePath).Length;
                if (len > 0 && len <= 4 * 1024 * 1024)
                {
                    using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Write, FileShare.None);
                    var zeros = new byte[Math.Min((int)len, 8192)];
                    long remaining = len;
                    while (remaining > 0)
                    {
                        var chunk = (int)Math.Min(remaining, zeros.Length);
                        fs.Write(zeros, 0, chunk);
                        remaining -= chunk;
                    }

                    fs.Flush(flushToDisk: false);
                }

                File.Delete(filePath);
            }
        }
        catch
        {
            try
            {
                File.Delete(filePath);
            }
            catch
            {
                // Best-effort cleanup.
            }
        }
    }

    private static string SanitizeFileToken(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (var ch in name)
        {
            sb.Append(char.IsLetterOrDigit(ch) || ch is '.' or '_' or '-' ? ch : '_');
        }

        return sb.Length == 0 ? "secret" : sb.ToString();
    }

    private static async Task<(string Text, bool Truncated)> ReadStreamBoundedAsync(
        Stream stream,
        int maxBytes,
        bool drainOnTruncate,
        CancellationToken ct)
    {
        using var ms = new MemoryStream(capacity: Math.Min(maxBytes, 8192));
        var buffer = new byte[8192];
        var truncated = false;

        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (!truncated)
            {
                var remaining = maxBytes - (int)ms.Length;
                if (remaining > 0)
                {
                    var toWrite = Math.Min(remaining, read);
                    ms.Write(buffer, 0, toWrite);
                    if (read > toWrite)
                    {
                        truncated = true;
                        if (!drainOnTruncate)
                        {
                            break;
                        }
                    }
                }
                else
                {
                    truncated = true;
                    if (!drainOnTruncate)
                    {
                        break;
                    }
                }
            }
            else if (!drainOnTruncate)
            {
                break;
            }
        }

        var text = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        return (text, truncated);
    }
}
