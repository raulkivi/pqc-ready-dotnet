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

    public void Analyzed(Project project, IReadOnlySet<string> unresolved)
    {
        var entry = EntryFor(project.FilePath ?? project.Name, project.Language);
        entry.SourceFiles = Math.Max(entry.SourceFiles, project.Documents.Count());
        entry.Unresolved.UnionWith(unresolved);
    }

    public void Skipped(Project project) =>
        Mark(EntryFor(project.FilePath ?? project.Name, project.Language), CoverageStatus.Skipped, $"language not supported: {project.Language}");

    /// <summary>Attributes a workspace failure to the project file named in its text, else to <paramref name="fallbackPath"/>.</summary>
    public void Failed(string message, string fallbackPath)
    {
        var path = ProjectFileInMessage().Match(message) is { Success: true } match ? match.Groups[1].Value : fallbackPath;
        Mark(EntryFor(path, LanguageOf(path)), CoverageStatus.Failed, message);
    }

    public ScanCoverage Build() =>
        new(entries
            .Select(e => new ProjectCoverage(
                Path.GetFileNameWithoutExtension(e.Key),
                RepositoryPaths.Relative(repositoryRoot, e.Key),
                e.Value.Language,
                e.Value.Status,
                e.Value.SourceFiles,
                e.Value.Unresolved.Count,
                e.Value.Notes.Count == 0 ? null : RepositoryPaths.Redact(repositoryRoot, string.Join("; ", e.Value.Notes))))
            .OrderBy(p => p.Path, StringComparer.Ordinal)
            .ToList());

    private static void Mark(Entry entry, CoverageStatus status, string note)
    {
        entry.Status = status;
        if (!entry.Notes.Contains(note))
        {
            entry.Notes.Add(note);
        }
    }

    private Entry EntryFor(string path, string language)
    {
        if (!entries.TryGetValue(path, out var entry))
        {
            entries[path] = entry = new Entry(language);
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

    private sealed class Entry(string language)
    {
        public string Language { get; } = language;

        public CoverageStatus Status { get; set; } = CoverageStatus.Analyzed;

        public int SourceFiles { get; set; }

        public HashSet<string> Unresolved { get; } = new(StringComparer.Ordinal);

        public List<string> Notes { get; } = [];
    }
}
