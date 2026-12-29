using Hasp.Core;

namespace Hasp.Cli;

internal static class TerminalPrompt
{
    public static string ResolveVaultDir(string? explicitDir)
    {
        if (!string.IsNullOrWhiteSpace(explicitDir))
        {
            return Path.GetFullPath(explicitDir);
        }

        var envDir = Environment.GetEnvironmentVariable("HASP_DIR");
        if (!string.IsNullOrWhiteSpace(envDir))
        {
            return Path.GetFullPath(envDir);
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".hasp");
    }

    public static VaultStore OpenVault(string vaultDir)
    {
        if (VaultStore.IsPassphraseProtected(vaultDir))
        {
            var passphrase = ReadPassphrase("Vault passphrase: ", confirm: false, "HASP_PASSPHRASE");
            return VaultStore.OpenWithPassphrase(vaultDir, passphrase);
        }

        return VaultStore.OpenWithKeyFile(vaultDir);
    }

    public static string ReadSecretFromStdinOrTty(string prompt)
    {
        if (Console.IsInputRedirected)
        {
            var raw = Console.In.ReadToEnd();
            if (raw.EndsWith("\r\n", StringComparison.Ordinal))
            {
                raw = raw[..^2];
            }
            else if (raw.EndsWith('\n'))
            {
                raw = raw[..^1];
            }

            if (string.IsNullOrEmpty(raw))
            {
                throw new InvalidOperationException("No secret value received on stdin.");
            }

            return raw;
        }

        var val = ReadHiddenTty(prompt);
        if (string.IsNullOrEmpty(val))
        {
            throw new InvalidOperationException("Secret value must not be empty.");
        }

        return val;
    }

    public static string ReadPassphrase(string prompt, bool confirm, params string[] envVarNames)
    {
        foreach (var envName in envVarNames)
        {
            var fromEnv = Environment.GetEnvironmentVariable(envName);
            if (!string.IsNullOrWhiteSpace(fromEnv))
            {
                return fromEnv;
            }
        }

        if (Console.IsInputRedirected)
        {
            var line = Console.In.ReadLine();
            if (string.IsNullOrWhiteSpace(line))
            {
                throw new InvalidOperationException("Passphrase must not be empty.");
            }

            return line;
        }

        var first = ReadHiddenTty(prompt);
        if (string.IsNullOrWhiteSpace(first))
        {
            throw new InvalidOperationException("Passphrase must not be empty.");
        }

        if (confirm)
        {
            var second = ReadHiddenTty("Confirm passphrase: ");
            if (!VaultCrypto.FixedTimeEqualsUtf8(first, second))
            {
                throw new InvalidOperationException("Passphrases do not match.");
            }
        }

        return first;
    }

    private static string ReadHiddenTty(string prompt)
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
}
