namespace PqcReady.Tool.Files;

/// <summary>
/// Lists files under a root. Unreadable or vanished directories are skipped and links (symlinks and junctions, not
/// cloud placeholders) are not followed, so a permission error, a race or a link cycle cannot end a scan.
/// </summary>
public static class RepositoryFileWalker
{
    public static IReadOnlySet<string> Extensions { get; } =
        new HashSet<string>([".pem", ".crt", ".cer", ".der", ".pfx", ".p12", ".key", ".pub"], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ExcludedDirectories =
        new(["bin", "obj", ".git", "node_modules"], StringComparer.OrdinalIgnoreCase);

    /// <summary>Certificate, key and config files, outside build output and dependency folders.</summary>
    public static IEnumerable<string> Enumerate(string root, SkippedLinks? skipped = null) =>
        Enumerate(root, file => Extensions.Contains(Path.GetExtension(file)) || ConfigFileScanner.IsConfigFile(file), skipped);

    /// <summary>Files matching <paramref name="include"/>, outside build output and dependency folders.</summary>
    public static IEnumerable<string> Enumerate(string root, Func<string, bool> include, SkippedLinks? skipped = null) =>
        Walk(root, include, skipExcluded: true, skipped);

    /// <summary>Every file, build output included.</summary>
    public static IEnumerable<string> EnumerateAll(string root, SkippedLinks? skipped = null) =>
        Walk(root, _ => true, skipExcluded: false, skipped);

    private static IEnumerable<string> Walk(string root, Func<string, bool> include, bool skipExcluded, SkippedLinks? skipped)
    {
        var pending = new Stack<string>([root]);
        while (pending.Count > 0)
        {
            var (files, children) = List(pending.Pop(), skipped);
            foreach (var file in files.Where(include))
            {
                yield return file;
            }

            foreach (var child in children)
            {
                if (!skipExcluded || !ExcludedDirectories.Contains(Path.GetFileName(child)))
                {
                    pending.Push(child);
                }
            }
        }
    }

    // A directory deleted after its parent was listed is skipped like an inaccessible one.
    private static (string[] Files, string[] Children) List(string directory, SkippedLinks? skipped)
    {
        try
        {
            var listing = FileLinks.List(directory, skipped);
            return (
                [.. listing.Files.Order(StringComparer.Ordinal)],
                [.. listing.Directories.OrderDescending(StringComparer.Ordinal)]);
        }
        catch (DirectoryNotFoundException)
        {
            return ([], []);
        }
    }
}
