namespace PqcReady.Tool.Files;

/// <summary>
/// The git work tree root, which output paths are relative to. It looks for the <c>.git</c> marker instead of running git,
/// because git is missing or refuses (<c>dubious ownership</c>) in many CI containers.
/// </summary>
public static class RepositoryRootLocator
{
    /// <summary>The nearest directory at or above <paramref name="startDirectory"/> with a <c>.git</c> directory or file, else null.</summary>
    public static string? Find(string startDirectory)
    {
        for (var directory = new DirectoryInfo(Path.GetFullPath(startDirectory)); directory is not null; directory = directory.Parent)
        {
            // A worktree or submodule has a .git file, not a directory.
            var marker = Path.Combine(directory.FullName, ".git");
            if (Directory.Exists(marker) || File.Exists(marker))
            {
                return directory.FullName;
            }
        }

        return null;
    }

    /// <summary>The root, or the start directory outside git.</summary>
    public static string Locate(string startDirectory) => Find(startDirectory) ?? startDirectory;
}
