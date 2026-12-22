using System.Collections.Immutable;
using System.Globalization;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>What one project's analysis found; <see cref="Unresolved"/> are the keys from <see cref="UnresolvedReferences"/>.</summary>
public sealed record ProjectAnalysis(IReadOnlyList<LocatedFinding> Findings, IReadOnlyList<string> Warnings, IReadOnlySet<string> Unresolved);

/// <summary>Runs the analyzers on one loaded project, however it was loaded.</summary>
public sealed class ProjectAnalyzer(ImmutableArray<DiagnosticAnalyzer> analyzers, DiagnosticFindingFactory factory, UserCatalogFiles? catalogs = null)
{
    private const string AnalyzerExceptionId = "AD0001";

    /// <summary>Null when the project has no compilation.</summary>
    public async Task<ProjectAnalysis?> AnalyzeAsync(Project project, CancellationToken cancellationToken)
    {
        var compilation = await project.GetCompilationAsync(cancellationToken);
        if (compilation is null)
        {
            return null;
        }

        catalogs?.Observe(compilation);
        var findings = new List<LocatedFinding>();
        var warnings = new List<string>();
        foreach (var diagnostic in await DiagnosticsAsync(project, compilation, cancellationToken))
        {
            if (diagnostic.Id == AnalyzerExceptionId)
            {
                warnings.Add($"{project.Name}: {diagnostic.GetMessage()}");
            }
            else if (diagnostic.Id == RuleIds.PQC900)
            {
                // About the catalog file, not about an algorithm, so it must not enter the inventory.
                if (diagnostic is { IsSuppressed: false, Severity: > DiagnosticSeverity.Hidden })
                {
                    warnings.Add(CatalogWarning(diagnostic));
                }
            }
            else if (factory.Create(diagnostic) is { } finding)
            {
                findings.Add(finding);
            }
        }

        return new ProjectAnalysis(findings, warnings, UnresolvedReferences.Find(project, compilation));
    }

    private static string CatalogWarning(Diagnostic diagnostic)
    {
        var place = diagnostic.Location.GetLineSpan();
        return UserCatalogFiles.Message(
            place.Path, new UserCatalogError(place.StartLinePosition.Line + 1, diagnostic.GetMessage(CultureInfo.InvariantCulture)));
    }

    private async Task<ImmutableArray<Diagnostic>> DiagnosticsAsync(Project project, Compilation compilation, CancellationToken cancellationToken)
    {
        // Suppressed diagnostics are kept so --include-hidden can show them; hidden ones are reported by default.
        var options = new CompilationWithAnalyzersOptions(
            catalogs?.AddTo(project.AnalyzerOptions) ?? project.AnalyzerOptions,
            onAnalyzerException: null,
            concurrentAnalysis: true,
            logAnalyzerExecutionTime: false,
            reportSuppressedDiagnostics: true);
        return await InventorySeverities.Apply(compilation, analyzers).WithAnalyzers(analyzers, options).GetAnalyzerDiagnosticsAsync(cancellationToken);
    }
}
