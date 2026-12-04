namespace PqcReady.Tool.Files;

/// <summary>Lists certificate and key files under a root, skipping build output and dependency folders.</summary>
public static class RepositoryFileWalker
{
    public static IReadOnlySet<string> Extensions { get; } =
        new HashSet<string>([".pem", ".crt", ".cer", ".der", ".pfx", ".p12", ".key", ".pub"], StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> ExcludedDirectories =
        new(["bin", "obj", ".git", "node_modules"], StringComparer.OrdinalIgnoreCase);

    public static IEnumerable<string> Enumerate(string root)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var pending = new Stack<string>([root]);
        while (pending.Count > 0)
        {
            var directory = pending.Pop();
            foreach (var file in Directory.EnumerateFiles(directory, "*", options).Order(StringComparer.Ordinal))
            {
                if (Extensions.Contains(Path.GetExtension(file)) || ConfigFileScanner.IsConfigFile(file))
                {
                    yield return file;
                }
            }

            foreach (var child in Directory.EnumerateDirectories(directory, "*", options).OrderDescending(StringComparer.Ordinal))
            {
                if (!ExcludedDirectories.Contains(Path.GetFileName(child)))
                {
                    pending.Push(child);
                }
            }
        }
    }
}
