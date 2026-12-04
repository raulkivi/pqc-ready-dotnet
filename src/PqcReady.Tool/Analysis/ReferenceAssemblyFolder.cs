namespace PqcReady.Tool.Analysis;

/// <summary>
/// The metadata reference files a from-sources compilation gets. A project file would pick a few framework assemblies;
/// without one, every assembly of the framework is referenced so no framework type goes unresolved.
/// </summary>
public static class ReferenceAssemblyFolder
{
    private const string Dll = "*.dll";

    /// <summary>The framework assemblies and the <c>Facades</c> that forward netstandard and System.Runtime types to them.</summary>
    public static IReadOnlyList<string> Assemblies(string folder)
    {
        var facades = Path.Combine(folder, "Facades");
        return
        [
            .. Directory.EnumerateFiles(folder, Dll).Order(StringComparer.Ordinal),
            .. Directory.Exists(facades) ? Directory.EnumerateFiles(facades, Dll).Order(StringComparer.Ordinal) : Enumerable.Empty<string>(),
        ];
    }
}
