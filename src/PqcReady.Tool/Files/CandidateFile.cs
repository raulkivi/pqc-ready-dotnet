namespace PqcReady.Tool.Files;

/// <summary>A certificate or key file too large to be one; it is reported, not read.</summary>
public sealed class FileTooLargeException(string path) : IOException($"{Path.GetFileName(path)} is larger than {CandidateFile.MaxBytes} bytes.");

/// <summary>
/// Reads a certificate or key file whole. Real ones are a few KiB, and even a large bundle or PFX is far below the cap,
/// so a file over it is not read: a repository could otherwise exhaust memory with one file.
/// </summary>
public static class CandidateFile
{
    public const long MaxBytes = 8L * 1024 * 1024;

    public const string TooLarge = CertificateFileScanner.Unreadable + ": larger than 8 MiB";

    /// <exception cref="FileTooLargeException">The file holds more than <see cref="MaxBytes"/> bytes.</exception>
    public static byte[] ReadAllBytes(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > MaxBytes)
        {
            throw new FileTooLargeException(path);
        }

        // A file that grows after the check is read only up to one byte past the length seen, so the cap still holds.
        var buffer = new byte[stream.Length + 1];
        var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        if (read > MaxBytes)
        {
            throw new FileTooLargeException(path);
        }

        return buffer[..read];
    }
}
