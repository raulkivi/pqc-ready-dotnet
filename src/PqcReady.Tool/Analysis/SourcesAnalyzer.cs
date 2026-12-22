using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Compiles a directory's C# and Visual Basic files against .NET Framework reference assemblies, without MSBuild, so an
/// old-style project that the SDK's MSBuild cannot load is still analyzed. Each language is one project.
/// </summary>
public sealed class SourcesAnalyzer(ImmutableArray<DiagnosticAnalyzer> analyzers, SourcesOptions options, IReferenceAssemblyResolver referenceAssemblies, SkippedLinks? skipped = null, UserCatalogFiles? catalogs = null)
    : ICodeAnalyzer
{
    public async Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        var warnings = new List<string>();
        var coverage = new CoverageBuilder(factory.RepositoryRoot);

        // An unreadable file cannot be compiled. It is named in a warning; coverage has no status for a missing file, so it is not marked partial.
        var discovered = SourceFileDiscovery.Find(path, skipped);
        warnings.AddRange(discovered
            .Where(f => f.IsUnreadable)
            .Select(f => $"{RepositoryPaths.Relative(factory.RepositoryRoot, f.Path)}: unreadable source file, skipped"));

        // Generated files are compiled so hand-written code that uses their types binds; the analyzers skip them and they are not counted.
        var languages = discovered
            .Where(f => !f.IsUnreadable)
            .GroupBy(f => f.Language)
            .Where(g => g.Any(f => !f.IsGenerated))
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .ToList();
        if (languages.Count == 0)
        {
            warnings.Add($"no C# or Visual Basic source files under {RepositoryPaths.Relative(factory.RepositoryRoot, path)}");
            return new CodeAnalysisResult([], failures, warnings, coverage.Build());
        }

        string assemblyFolder;
        try
        {
            assemblyFolder = await referenceAssemblies.ResolveAsync(options.Framework, cancellationToken);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException
                                     || (exception is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            var message = $"reference assemblies for {options.Framework.Moniker} ({options.Framework.PackageId} {NetFrameworkTarget.PackageVersion}) not available: {exception.Message}";
            failures.Add($"{path}: {message}");
            coverage.Failed(message, path);
            return new CodeAnalysisResult([], failures, warnings, coverage.Build());
        }

        var references = ReferenceAssemblyFolder.Assemblies(assemblyFolder).Concat(LibraryReferences.Expand(options.References)).ToList();
        var projectAnalyzer = new ProjectAnalyzer(analyzers, factory, catalogs);
        var findings = new List<LocatedFinding>();
        using var workspace = new AdhocWorkspace();
        foreach (var files in languages)
        {
            var name = $"{Path.GetFileName(path)} ({files.Key}, {options.Framework.Moniker})";
            var project = SourcesProjectFactory.Add(workspace, name, files.Key, files.Select(f => f.Path), references);
            if (await projectAnalyzer.AnalyzeAsync(project, cancellationToken) is not { } analysis)
            {
                failures.Add($"{name}: no compilation");
                coverage.Failed("no compilation", path);
                continue;
            }

            coverage.AnalyzedSources(name, path, files.Key, files.Count(f => !f.IsGenerated), analysis.Unresolved);
            findings.AddRange(analysis.Findings);
            warnings.AddRange(analysis.Warnings);
        }

        return new CodeAnalysisResult(findings, failures, warnings.Distinct().ToList(), coverage.Build());
    }
}
