using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.MSBuild;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Loads a solution or project with MSBuildWorkspace and runs the given analyzers on every C# and Visual Basic project.
/// Call <see cref="MsBuildRegistration.EnsureRegistered"/> before the first use.
/// </summary>
public sealed class SolutionAnalyzer(ImmutableArray<DiagnosticAnalyzer> analyzers)
{
    private const string AnalyzerExceptionId = "AD0001";

    public async Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken)
    {
        var failures = new List<string>();
        var warnings = new List<string>();
        var coverage = new CoverageBuilder(factory.RepositoryRoot);
        using var workspace = MSBuildWorkspace.Create();
        using var registration = workspace.RegisterWorkspaceFailedHandler(e =>
        {
            if (e.Diagnostic.Kind == WorkspaceDiagnosticKind.Failure)
            {
                failures.Add(e.Diagnostic.Message);
                coverage.Failed(e.Diagnostic.Message, path);
            }
        });

        IReadOnlyList<Project> projects;
        try
        {
            projects = await OpenAsync(workspace, path, cancellationToken);
        }
        catch (Exception exception) when (exception is InvalidOperationException or IOException or ArgumentException)
        {
            failures.Add($"{path}: {exception.Message}");
            coverage.Failed(exception.Message, path);
            return new CodeAnalysisResult([], failures, warnings, coverage.Build());
        }

        var findings = new List<LocatedFinding>();
        foreach (var project in projects)
        {
            if (!SupportedLanguages.IsSupported(project.Language))
            {
                coverage.Skipped(project);
                continue;
            }

            var compilation = await project.GetCompilationAsync(cancellationToken);
            if (compilation is null)
            {
                failures.Add($"{project.Name}: no compilation");
                coverage.Failed("no compilation", project.FilePath ?? project.Name);
                continue;
            }

            coverage.Analyzed(project, UnresolvedReferences.Find(project, compilation));

            foreach (var diagnostic in await AnalyzeAsync(project, compilation, cancellationToken))
            {
                if (diagnostic.Id == AnalyzerExceptionId)
                {
                    warnings.Add($"{project.Name}: {diagnostic.GetMessage()}");
                }
                else if (factory.Create(diagnostic) is { } finding)
                {
                    findings.Add(finding);
                }
            }
        }

        // A multi-targeted project appears once per target framework with the same source lines.
        return new CodeAnalysisResult(findings.Distinct().ToList(), failures, warnings, coverage.Build());
    }

    // A project target loads its referenced projects too; only the target itself is scanned.
    private static async Task<IReadOnlyList<Project>> OpenAsync(MSBuildWorkspace workspace, string path, CancellationToken cancellationToken) =>
        path.EndsWith(".sln", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".slnx", StringComparison.OrdinalIgnoreCase)
            ? (await workspace.OpenSolutionAsync(path, cancellationToken: cancellationToken)).Projects.ToList()
            : [await workspace.OpenProjectAsync(path, cancellationToken: cancellationToken)];

    private async Task<ImmutableArray<Diagnostic>> AnalyzeAsync(Project project, Compilation compilation, CancellationToken cancellationToken)
    {
        // Suppressed diagnostics are kept so --include-hidden can show them; hidden ones are reported by default.
        var options = new CompilationWithAnalyzersOptions(
            project.AnalyzerOptions,
            onAnalyzerException: null,
            concurrentAnalysis: true,
            logAnalyzerExecutionTime: false,
            reportSuppressedDiagnostics: true);
        return await compilation.WithAnalyzers(analyzers, options).GetAnalyzerDiagnosticsAsync(cancellationToken);
    }
}
