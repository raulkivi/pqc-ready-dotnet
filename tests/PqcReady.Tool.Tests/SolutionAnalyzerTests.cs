using Microsoft.CodeAnalysis;
using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

[Collection(MsBuildCollection.Name)]
public class SolutionAnalyzerTests
{
    [Fact]
    public async Task Finds_the_legacy_sample_findings_on_their_lines()
    {
        var root = RepositoryRoot.Find();
        var project = Path.Combine(root, "samples", "Legacy", "Legacy.csproj");
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(project, new DiagnosticFindingFactory(root), CancellationToken.None);

        Assert.Empty(result.LoadFailures);
        var lines = result.Findings
            .Where(f => f.Location.Path == "samples/Legacy/Program.cs")
            .Select(f => (f.RuleId, f.Location.Line))
            .ToList();
        Assert.Contains((RuleIds.PQC001, (int?)12), lines);
        Assert.Contains((RuleIds.PQC002, (int?)13), lines);
        Assert.Contains((RuleIds.PQC004, (int?)15), lines);
        Assert.Contains((RuleIds.PQC010, (int?)12), lines);
        Assert.Contains((RuleIds.PQC011, (int?)16), lines);
        Assert.Contains((RuleIds.PQC012, (int?)17), lines);
        Assert.Contains((RuleIds.PQC013, (int?)18), lines);
        Assert.Contains((RuleIds.PQC020, (int?)19), lines);
        Assert.Contains((RuleIds.PQC021, (int?)20), lines);
        Assert.DoesNotContain(result.Findings, f => f.Use.Algorithm == DiagnosticFindingFactory.UnknownAlgorithm);
    }

    [Fact]
    public async Task Legacy_sample_diagnostics_carry_the_parameters_the_analyzers_extracted()
    {
        var root = RepositoryRoot.Find();
        var project = Path.Combine(root, "samples", "Legacy", "Legacy.csproj");
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(project, new DiagnosticFindingFactory(root), CancellationToken.None);

        var names = result.Findings.Select(f => AlgorithmNames.Name(f.Use)).Distinct().ToList();
        foreach (var expected in new[] { "RSA-2048", "ECDSA-P-256", "AES-128", "SHA-256", "ML-KEM-512", "ML-DSA-87", "TLS-1.2" })
        {
            Assert.Contains(expected, names);
        }
    }

    [Fact]
    public async Task Reports_a_project_that_does_not_load()
    {
        var missing = Path.Combine(Path.GetTempPath(), "pqc-ready-missing-" + Guid.NewGuid().ToString("N") + ".csproj");
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(missing, new DiagnosticFindingFactory(Path.GetTempPath()), CancellationToken.None);

        Assert.NotEmpty(result.LoadFailures);
        Assert.Empty(result.Findings);
    }

    [Fact]
    public async Task Covers_the_legacy_sample_as_one_analyzed_project()
    {
        var root = RepositoryRoot.Find();
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(Path.Combine(root, "samples", "Legacy", "Legacy.csproj"), new DiagnosticFindingFactory(root), CancellationToken.None);

        var project = Assert.Single(result.Coverage.Projects);
        Assert.Equal("samples/Legacy/Legacy.csproj", project.Path);
        Assert.Equal(CoverageStatus.Analyzed, project.Status);
        Assert.True(project.SourceFiles > 0);
        Assert.Equal(0, project.UnresolvedReferences);
        Assert.False(result.Coverage.IsPartial);
    }

    [Fact]
    public async Task Counts_unresolved_references_and_marks_the_scan_partial()
    {
        var root = RepositoryRoot.Find();
        using var unresolved = new UnresolvedProject();
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(unresolved.ProjectPath, new DiagnosticFindingFactory(root), CancellationToken.None);

        var project = Assert.Single(result.Coverage.Projects);
        Assert.Equal(CoverageStatus.Analyzed, project.Status);
        Assert.True(project.UnresolvedReferences > 0);
        Assert.True(result.Coverage.IsPartial);
    }

    [Fact]
    public async Task A_project_that_does_not_load_is_a_failed_coverage_entry_with_the_failure_as_note()
    {
        var missing = Path.Combine(Path.GetTempPath(), "pqc-ready-missing-" + Guid.NewGuid().ToString("N") + ".csproj");
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(missing, new DiagnosticFindingFactory(Path.GetTempPath()), CancellationToken.None);

        var project = Assert.Single(result.Coverage.Projects);
        Assert.Equal(CoverageStatus.Failed, project.Status);
        Assert.False(string.IsNullOrWhiteSpace(project.Note));
        Assert.True(result.Coverage.IsPartial);
    }

    // MSBuildWorkspace loads only C# and Visual Basic, both covered, so the skipped status is reachable through the language check alone.
    [Theory]
    [InlineData(LanguageNames.CSharp, true)]
    [InlineData(LanguageNames.VisualBasic, true)]
    [InlineData(LanguageNames.FSharp, false)]
    public void Only_the_languages_the_analyzers_register_for_are_supported(string language, bool expected) =>
        Assert.Equal(expected, SupportedLanguages.IsSupported(language));
}
