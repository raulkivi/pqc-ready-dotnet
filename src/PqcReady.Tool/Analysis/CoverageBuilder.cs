using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Collects per-project coverage. A multi-targeted project shows up once per target framework, so entries merge by project file:
/// a failed or skipped status wins, source files take the maximum and unresolved references are a union.
/// </summary>
public sealed partial class CoverageBuilder(string repositoryRoot)
{
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);

    [GeneratedRegex(@"'([^']+\.(?:cs|vb|fs)proj)'", RegexOptions.IgnoreCase)]
    private static partial Regex ProjectFileInMessage();

    public void Analyzed(Project project, IReadOnlySet<string> unresolved) =>
        Record(EntryFor(project.FilePath ?? project.Name, project.Language), project.Documents.Count(), unresolved);

    /// <summary>
    /// A directory compiled from its sources has no project file; one entry per language keeps its C# and Visual Basic apart.
    /// </summary>
    public void AnalyzedSources(string name, string directory, string language, int sourceFiles, IReadOnlySet<string> unresolved) =>
        Record(EntryFor($"{directory}|{language}", name, directory, language), sourceFiles, unresolved);

    public void Skipped(Project project) =>
        Mark(EntryFor(project.FilePath ?? project.Name, project.Language), CoverageStatus.Skipped, $"language not supported: {project.Language}");

    /// <summary>A project file whose extension has no language: it is skipped, and the scan is partial.</summary>
    public void SkippedProjectType(string projectPath) =>
        Mark(EntryFor(projectPath, "unknown"), CoverageStatus.Skipped, $"project type not supported: {Path.GetExtension(projectPath).ToLowerInvariant()}");

    /// <summary>Attributes a workspace failure to the project file named in its text, else to <paramref name="fallbackPath"/>.</summary>
    public void Failed(string message, string fallbackPath)
    {
        var path = ProjectFileInMessage().Match(message) is { Success: true } match ? match.Groups[1].Value : fallbackPath;
        Mark(EntryFor(path, LanguageOf(path)), CoverageStatus.Failed, message);
    }

    public ScanCoverage Build() =>
        new(entries.Values
            .Select(e => new ProjectCoverage(
                e.Name,
                RepositoryPaths.Relative(repositoryRoot, e.Path),
                e.Language,
                e.Status,
                e.SourceFiles,
                e.Unresolved.Count,
                e.Notes.Count == 0 ? null : RepositoryPaths.Redact(repositoryRoot, string.Join("; ", e.Notes))))
            .OrderBy(p => p.Path, StringComparer.Ordinal)
            .ThenBy(p => p.Language, StringComparer.Ordinal)
            .ToList());

    private static void Record(Entry entry, int sourceFiles, IReadOnlySet<string> unresolved)
    {
        entry.SourceFiles = Math.Max(entry.SourceFiles, sourceFiles);
        entry.Unresolved.UnionWith(unresolved);
    }

    private static void Mark(Entry entry, CoverageStatus status, string note)
    {
        entry.Status = status;
        if (!entry.Notes.Contains(note))
        {
            entry.Notes.Add(note);
        }
    }

    private Entry EntryFor(string path, string language) => EntryFor(path, Path.GetFileNameWithoutExtension(path), path, language);

    private Entry EntryFor(string key, string name, string path, string language)
    {
        if (!entries.TryGetValue(key, out var entry))
        {
            entries[key] = entry = new Entry(name, path, language);
        }

        return entry;
    }

    private static string LanguageOf(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".csproj" => LanguageNames.CSharp,
        ".vbproj" => LanguageNames.VisualBasic,
        ".fsproj" => LanguageNames.FSharp,
        _ => "unknown",
    };

    private sealed class Entry(string name, string path, string language)
    {
        public string Name { get; } = name;

        public string Path { get; } = path;

        public string Language { get; } = language;

        public CoverageStatus Status { get; set; } = CoverageStatus.Analyzed;

        public int SourceFiles { get; set; }

        public HashSet<string> Unresolved { get; } = new(StringComparer.Ordinal);

        public List<string> Notes { get; } = [];
    }
}
