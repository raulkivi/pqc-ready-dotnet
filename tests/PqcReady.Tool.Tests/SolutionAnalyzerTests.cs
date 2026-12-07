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

    [Fact]
    public async Task A_project_type_without_a_language_is_skipped_not_a_load_failure()
    {
        using var temp = new TempDirectory();
        File.WriteAllText(temp.File("App/App.csproj"), "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
        File.WriteAllText(temp.File("App/Program.cs"), "class Program { static void Main() { } }");
        File.WriteAllText(temp.File("dock/docker-compose.dcproj"), "<Project Sdk=\"Microsoft.Docker.Sdk\"></Project>");
        var solution = temp.File("Mixed.sln");
        File.WriteAllText(solution, SolutionWith(("App", "App/App.csproj", "{9A19103F-16F7-4668-BE54-9A1E7A4F7556}"), ("dock", "dock/docker-compose.dcproj", "{E53339B2-1760-4266-BCC7-CA923CBCF16C}")));
        var analyzer = new SolutionAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        var result = await analyzer.AnalyzeAsync(solution, new DiagnosticFindingFactory(temp.Path), CancellationToken.None);

        Assert.Empty(result.LoadFailures);
        var skipped = Assert.Single(result.Coverage.Projects, p => p.Status == CoverageStatus.Skipped);
        Assert.Equal("dock/docker-compose.dcproj", skipped.Path);
        Assert.Equal("project type not supported: .dcproj", skipped.Note);
        Assert.DoesNotContain(result.Coverage.Projects, p => p.Status == CoverageStatus.Failed);
        Assert.True(result.Coverage.IsPartial);
    }

    private static string SolutionWith(params (string Name, string Path, string TypeGuid)[] projects) =>
        "Microsoft Visual Studio Solution File, Format Version 12.00\n"
        + string.Concat(projects.Select((p, i) =>
            $"Project(\"{p.TypeGuid}\") = \"{p.Name}\", \"{p.Path}\", \"{{00000000-0000-0000-0000-00000000000{i + 1}}}\"\nEndProject\n"));

    // MSBuildWorkspace loads only C# and Visual Basic, both covered, so the skipped status is reachable through the language check alone.
    [Theory]
    [InlineData(LanguageNames.CSharp, true)]
    [InlineData(LanguageNames.VisualBasic, true)]
    [InlineData(LanguageNames.FSharp, false)]
    public void Only_the_languages_the_analyzers_register_for_are_supported(string language, bool expected) =>
        Assert.Equal(expected, SupportedLanguages.IsSupported(language));
}
