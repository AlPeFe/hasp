using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Hasp.Core;

/// <summary>
/// Multi-encoding secret redaction engine. Scrubs raw, URL-encoded, Base64/Base64Url,
/// and JSON-escaped variants of all active secrets (&gt;= 4 characters) from stdout, stderr,
/// and HTTP responses while reporting the exact redaction count.
/// </summary>
public sealed class SecretRedactor
{
    public const string RedactedPlaceholder = "[REDACTED]";
    public const int MinimumSecretLength = 4;

    private readonly Regex? _matcher;

    public SecretRedactor(IEnumerable<string> secretValues)
    {
        ArgumentNullException.ThrowIfNull(secretValues);

        var variants = new HashSet<string>(StringComparer.Ordinal);
        foreach (var secret in secretValues)
        {
            if (string.IsNullOrEmpty(secret) || secret.Length < MinimumSecretLength)
            {
                continue;
            }

            AddVariants(secret, variants);

            // For multi-line secrets (e.g. OpenSSH/PEM private keys), also scrub individual body lines
            // so partial-line leaks cannot bypass redaction.
            if (secret.Contains('\n', StringComparison.Ordinal))
            {
                foreach (var rawLine in secret.Split('\n'))
                {
                    var line = rawLine.Trim('\r', ' ', '\t');
                    if (line.Length < 16)
                    {
                        continue;
                    }

                    if (line.StartsWith("-----BEGIN ", StringComparison.Ordinal) ||
                        line.StartsWith("-----END ", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    AddVariants(line, variants);
                }
            }
        }

        if (variants.Count == 0)
        {
            _matcher = null;
            return;
        }

        // Longest-first ordering ensures longer secrets or encoded forms match before substrings.
        var orderedPatterns = variants
            .OrderByDescending(static v => v.Length)
            .ThenBy(static v => v, StringComparer.Ordinal)
            .Select(Regex.Escape);

        // Avoid RegexOptions.Compiled on per-request instances to prevent dynamic IL memory churn.
        var combinedPattern = string.Join('|', orderedPatterns);
        _matcher = new Regex(
            combinedPattern,
            RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(5));
    }

    public bool HasActiveSecrets => _matcher is not null;

    public RedactionResult Redact(string? input)
    {
        if (string.IsNullOrEmpty(input) || _matcher is null)
        {
            return new RedactionResult(input ?? string.Empty, 0);
        }

        var count = 0;
        try
        {
            var redacted = _matcher.Replace(input, _ =>
            {
                count++;
                return RedactedPlaceholder;
            });

            return new RedactionResult(redacted, count);
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed: never return unscrubbed text if regex scanning timed out.
            return new RedactionResult("[REDACTED:SCAN_TIMEOUT]", 1);
        }
    }

    public static RedactionResult Redact(string? input, IEnumerable<string> secretValues) =>
        new SecretRedactor(secretValues).Redact(input);

    private static void AddVariants(string secret, HashSet<string> variants)
    {
        AddIfEligible(secret, variants);

        // RFC 3986 percent-encoding (both uppercase %2F and lowercase %2f)
        var uriEscaped = Uri.EscapeDataString(secret);
        AddIfEligible(uriEscaped, variants);
        AddIfEligible(LowercasePercentHex(uriEscaped), variants);

        // Form URL-encoding (spaces as '+')
        var formEncoded = WebUtility.UrlEncode(secret);
        if (formEncoded is not null)
        {
            AddIfEligible(formEncoded, variants);
            AddIfEligible(LowercasePercentHex(formEncoded), variants);
        }

        // Base64, Base64Url, and Hex (lower/upper)
        var utf8Bytes = Encoding.UTF8.GetBytes(secret);
        try
        {
            var base64 = Convert.ToBase64String(utf8Bytes);
            AddIfEligible(base64, variants);
            var base64Url = base64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
            AddIfEligible(base64Url, variants);

            var hexLower = Convert.ToHexStringLower(utf8Bytes);
            AddIfEligible(hexLower, variants);
            AddIfEligible(hexLower.ToUpperInvariant(), variants);
        }
        finally
        {
            VaultCrypto.ZeroMemory(utf8Bytes);
        }

        // JSON-escaped variants (both default strict JsonEncodedText and relaxed RFC 8259 JSON)
        var strictJson = JsonEncodedText.Encode(secret).ToString();
        AddIfEligible(strictJson, variants);

        var relaxedJson = JsonEncodedText.Encode(secret, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).ToString();
        AddIfEligible(relaxedJson, variants);
    }

    private static void AddIfEligible(string? candidate, HashSet<string> variants)
    {
        if (!string.IsNullOrEmpty(candidate) && candidate.Length >= MinimumSecretLength)
        {
            variants.Add(candidate);
        }
    }

    private static string LowercasePercentHex(string input)
    {
        if (!input.Contains('%', StringComparison.Ordinal))
        {
            return input;
        }

        var chars = input.ToCharArray();
        for (var i = 0; i + 2 < chars.Length; i++)
        {
            if (chars[i] == '%')
            {
                chars[i + 1] = char.ToLowerInvariant(chars[i + 1]);
                chars[i + 2] = char.ToLowerInvariant(chars[i + 2]);
                i += 2;
            }
        }

        return new string(chars);
    }
}
