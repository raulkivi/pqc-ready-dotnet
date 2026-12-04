namespace PqcReady.Tool.Analysis;

/// <summary>The third-party assemblies given with <c>--reference</c>.</summary>
public static class LibraryReferences
{
    /// <summary>A .dll file as given; a directory gives its own .dll files, not those of subfolders, which often hold other target frameworks.</summary>
    public static IReadOnlyList<string> Expand(IEnumerable<string> references) =>
        references
            .SelectMany(r => Directory.Exists(r) ? Directory.EnumerateFiles(r, "*.dll").Order(StringComparer.Ordinal) : Enumerable.Repeat(r, 1))
            .ToList();
}
