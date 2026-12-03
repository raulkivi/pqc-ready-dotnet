namespace PqcReady.Tool.Model;

public static class RepositoryPaths
{
    public static string Relative(string repositoryRoot, string fullPath) =>
        Path.GetRelativePath(repositoryRoot, fullPath).Replace('\\', '/');
}
