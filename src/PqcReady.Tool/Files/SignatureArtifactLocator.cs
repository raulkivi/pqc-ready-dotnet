using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>
/// Finds the files whose signatures to read. Discovery takes a project's own assembly and packages, not the
/// third-party libraries copied beside them, which carry their publishers' signatures rather than the project's.
/// </summary>
public static class SignatureArtifactLocator
{
    private static readonly HashSet<string> ProjectExtensions = new([".csproj", ".vbproj"], StringComparer.OrdinalIgnoreCase);

    public static IEnumerable<string> Locate(SignatureOptions options, string filesRoot, SkippedLinks? skipped = null)
    {
        IEnumerable<string> found = options.Path switch
        {
            null => Discover(filesRoot, skipped),
            { } path when File.Exists(path) => SignatureFileScanner.IsSignable(path) ? [path] : [],
            { } path => RepositoryFileWalker.EnumerateAll(path, skipped).Where(SignatureFileScanner.IsSignable),
        };
        return found.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
    }

    private static IEnumerable<string> Discover(string filesRoot, SkippedLinks? skipped) =>
        RepositoryFileWalker.Enumerate(filesRoot, IsProjectFile, skipped).SelectMany(project => ArtifactsOf(project, skipped));

    private static bool IsProjectFile(string file) => ProjectExtensions.Contains(Path.GetExtension(file));

    private static IEnumerable<string> ArtifactsOf(string projectFile, SkippedLinks? skipped)
    {
        var bin = Path.Combine(Path.GetDirectoryName(projectFile)!, "bin");
        if (!Directory.Exists(bin))
        {
            return [];
        }

        var assembly = AssemblyName(projectFile);
        return RepositoryFileWalker.EnumerateAll(bin, skipped).Where(file => IsOwnArtifact(file, assembly));
    }

    private static bool IsOwnArtifact(string file, string assemblyName)
    {
        var name = Path.GetFileName(file);
        return name.Equals(assemblyName + ".dll", StringComparison.OrdinalIgnoreCase)
            || name.Equals(assemblyName + ".exe", StringComparison.OrdinalIgnoreCase)
            || Path.GetExtension(name).Equals(".nupkg", StringComparison.OrdinalIgnoreCase);
    }

    // An unevaluated property ($(...)) cannot be resolved without MSBuild, and an unreadable project has no name to read, so the file name stands in.
    private static string AssemblyName(string projectFile)
    {
        var fallback = Path.GetFileNameWithoutExtension(projectFile);
        try
        {
            var name = SafeXml.Load(projectFile).Descendants().FirstOrDefault(e => e.Name.LocalName == "AssemblyName")?.Value.Trim();
            return string.IsNullOrEmpty(name) || name.Contains("$(", StringComparison.Ordinal) ? fallback : name;
        }
        catch (Exception exception) when (exception is System.Xml.XmlException or IOException or UnauthorizedAccessException)
        {
            return fallback;
        }
    }
}
