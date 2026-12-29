using System.Security.Cryptography;
using System.Text;

namespace Hasp.Core;

/// <summary>
/// Safe atomic file I/O helpers with strict POSIX owner-only permissions (0600 / 0700).
/// </summary>
public static class HaspFileIo
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static void EnsurePrivateDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);

        if (!Directory.Exists(directory))
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(directory);
            }
            else
            {
                Directory.CreateDirectory(
                    directory,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
        else if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                directory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    /// <summary>
    /// Atomically writes bytes to <paramref name="targetPath"/> via a same-directory temporary file
    /// created with POSIX 0600 permissions, fsync'd to disk, and atomically renamed into place.
    /// </summary>
    public static void WriteAllBytesAtomic(string targetPath, ReadOnlySpan<byte> data, bool ownerOnly = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetPath);

        var fullTarget = Path.GetFullPath(targetPath);
        var dir = Path.GetDirectoryName(fullTarget)
            ?? throw new InvalidOperationException($"Cannot determine directory for '{targetPath}'.");

        if (!Directory.Exists(dir))
        {
            if (ownerOnly)
            {
                EnsurePrivateDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(dir);
            }
        }

        var suffix = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var tempPath = Path.Combine(dir, $".{Path.GetFileName(fullTarget)}.{suffix}.tmp");

        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096
            };

            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = ownerOnly
                    ? UnixFileMode.UserRead | UnixFileMode.UserWrite
                    : UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            }

            using (var stream = new FileStream(tempPath, options))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }

            if (!OperatingSystem.IsWindows() && ownerOnly)
            {
                File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            File.Move(tempPath, fullTarget, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(tempPath))
                {
                    File.Delete(tempPath);
                }
            }
            catch
            {
                // Best-effort temp cleanup.
            }

            throw;
        }
    }

    public static void WriteAllTextAtomic(string targetPath, string text, bool ownerOnly = true)
    {
        var bytes = Utf8NoBom.GetBytes(text);
        try
        {
            WriteAllBytesAtomic(targetPath, bytes, ownerOnly);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static void AppendLinePrivate(string targetPath, string line)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetPath);

        var fullTarget = Path.GetFullPath(targetPath);
        var dir = Path.GetDirectoryName(fullTarget);
        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
        {
            EnsurePrivateDirectory(dir);
        }

        var options = new FileStreamOptions
        {
            Mode = FileMode.Append,
            Access = FileAccess.Write,
            Share = FileShare.Read,
            BufferSize = 4096
        };

        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var bytes = Utf8NoBom.GetBytes(line + "\n");
        using var stream = new FileStream(fullTarget, options);
        stream.Write(bytes);
        stream.Flush(flushToDisk: true);
    }

    public static void SetUnixMode0600(string path)
    {
        if (!OperatingSystem.IsWindows() && File.Exists(path))
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }
}
