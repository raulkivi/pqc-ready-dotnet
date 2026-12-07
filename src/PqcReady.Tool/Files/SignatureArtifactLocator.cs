using System.Xml.Linq;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>
/// Finds the files whose signatures to read. Discovery takes a project's own assembly and packages, not the
/// third-party libraries copied beside them, which carry their publishers' signatures rather than the project's.
/// </summary>
public static class SignatureArtifactLocator
{
    private static readonly string[] SkippedDirectories = ["bin", "obj", ".git", "node_modules"];

    public static IEnumerable<string> Locate(SignatureOptions options, string filesRoot)
    {
        IEnumerable<string> found = options.Path switch
        {
            null => Discover(filesRoot),
            { } path when File.Exists(path) => SignatureFileScanner.IsSignable(path) ? [path] : [],
            { } path when Directory.Exists(path) => Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories).Where(SignatureFileScanner.IsSignable),
            _ => [],
        };
        return found.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
    }

    private static IEnumerable<string> Discover(string filesRoot) =>
        ProjectFiles(filesRoot).SelectMany(ArtifactsOf);

    private static IEnumerable<string> ProjectFiles(string directory)
    {
        foreach (var file in Directory.EnumerateFiles(directory))
        {
            if (Path.GetExtension(file) is { } extension
                && (extension.Equals(".csproj", StringComparison.OrdinalIgnoreCase) || extension.Equals(".vbproj", StringComparison.OrdinalIgnoreCase)))
            {
                yield return file;
            }
        }

        foreach (var child in Directory.EnumerateDirectories(directory))
        {
            if (SkippedDirectories.Contains(Path.GetFileName(child), StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var file in ProjectFiles(child))
            {
                yield return file;
            }
        }
    }

    private static IEnumerable<string> ArtifactsOf(string projectFile)
    {
        var bin = Path.Combine(Path.GetDirectoryName(projectFile)!, "bin");
        if (!Directory.Exists(bin))
        {
            return [];
        }

        var assembly = AssemblyName(projectFile);
        return Directory.EnumerateFiles(bin, "*", SearchOption.AllDirectories).Where(file => IsOwnArtifact(file, assembly));
    }

    private static bool IsOwnArtifact(string file, string assemblyName)
    {
        var name = Path.GetFileName(file);
        return name.Equals(assemblyName + ".dll", StringComparison.OrdinalIgnoreCase)
            || name.Equals(assemblyName + ".exe", StringComparison.OrdinalIgnoreCase)
            || Path.GetExtension(name).Equals(".nupkg", StringComparison.OrdinalIgnoreCase);
    }

    // An unevaluated property ($(...)) cannot be resolved without MSBuild, so the file name stands in.
    private static string AssemblyName(string projectFile)
    {
        var fallback = Path.GetFileNameWithoutExtension(projectFile);
        try
        {
            var name = XDocument.Load(projectFile).Descendants().FirstOrDefault(e => e.Name.LocalName == "AssemblyName")?.Value.Trim();
            return string.IsNullOrEmpty(name) || name.Contains("$(", StringComparison.Ordinal) ? fallback : name;
        }
        catch (System.Xml.XmlException)
        {
            return fallback;
        }
    }
}
