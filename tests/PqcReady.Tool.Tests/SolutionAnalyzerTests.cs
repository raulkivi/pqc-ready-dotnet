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

    [Fact]
    public async Task A_project_in_an_unsupported_language_is_skipped_with_a_note()
    {
        var root = RepositoryRoot.Find();
        var directory = Path.Combine(root, "samples", $"skipped-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var project = Path.Combine(directory, "Basic.vbproj");
            File.WriteAllText(project, "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
            File.WriteAllText(Path.Combine(directory, "Module1.vb"), "Module Module1\nEnd Module\n");
            var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

            var result = await analyzer.AnalyzeAsync(project, new DiagnosticFindingFactory(root), CancellationToken.None);

            var entry = Assert.Single(result.Coverage.Projects);
            Assert.Equal(CoverageStatus.Skipped, entry.Status);
            Assert.Equal("language not supported: Visual Basic", entry.Note);
            Assert.True(result.Coverage.IsPartial);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void Only_csharp_is_a_supported_language()
    {
        Assert.True(SupportedLanguages.IsSupported(Microsoft.CodeAnalysis.LanguageNames.CSharp));
        Assert.False(SupportedLanguages.IsSupported(Microsoft.CodeAnalysis.LanguageNames.VisualBasic));
    }
}
