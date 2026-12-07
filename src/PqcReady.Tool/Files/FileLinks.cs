namespace PqcReady.Tool.Files;

/// <summary>The files and subdirectories of one directory that are not links; each is a full path, in no particular order.</summary>
public sealed record DirectoryListing(IReadOnlyList<string> Files, IReadOnlyList<string> Directories);

/// <summary>
/// Decides what is a link and lists a directory without its links, so the file walker and the source discovery agree.
/// </summary>
public static class FileLinks
{
    // Cloud placeholders (OneDrive and similar) carry the reparse attribute but have no link target. Skipping on the
    // attribute alone would hide a synced repository from the scan; only a real symlink or junction is not followed.
    public static bool IsLink(FileAttributes attributes, string? linkTarget) =>
        attributes.HasFlag(FileAttributes.ReparsePoint) && linkTarget is not null;

    /// <exception cref="DirectoryNotFoundException">The directory does not exist.</exception>
    public static DirectoryListing List(string directory, SkippedLinks? skipped)
    {
        // No attribute is skipped here: the default would drop hidden and system entries, which the scan has always read.
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 };
        var files = new List<string>();
        var directories = new List<string>();
        foreach (var entry in new DirectoryInfo(directory).EnumerateFileSystemInfos("*", options))
        {
            if (IsLink(entry.Attributes, LinkTargetOf(entry)))
            {
                skipped?.Add(entry.FullName);
            }
            else if (entry is DirectoryInfo)
            {
                directories.Add(entry.FullName);
            }
            else
            {
                files.Add(entry.FullName);
            }
        }

        return new DirectoryListing(files, directories);
    }

    private static string? LinkTargetOf(FileSystemInfo entry)
    {
        // LinkTarget reads the file system, so only a reparse point pays for it.
        if (!entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return null;
        }

        try
        {
            return entry.LinkTarget;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A reparse point that cannot be read is treated as a link: skipped and counted, so it cannot end the scan.
            return string.Empty;
        }
    }
}
