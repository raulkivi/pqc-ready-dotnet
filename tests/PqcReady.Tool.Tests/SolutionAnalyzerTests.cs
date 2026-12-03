using PqcReady.Core;
using PqcReady.Tool.Analysis;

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
}
