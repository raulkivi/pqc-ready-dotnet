namespace PqcReady.Tool.Tests;

internal static class RepositoryRoot
{
    /// <summary>Walks up from the test assembly to the folder holding PqcReady.sln.</summary>
    public static string Find()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "PqcReady.sln")))
            {
                return directory.FullName;
            }
        }

        throw new InvalidOperationException("PqcReady.sln not found above " + AppContext.BaseDirectory);
    }
}
