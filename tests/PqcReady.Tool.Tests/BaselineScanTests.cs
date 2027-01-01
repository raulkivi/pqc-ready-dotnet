using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

/// <summary>A build gate over an old application: what is already there passes, what is added fails.</summary>
public sealed class BaselineScanTests : IDisposable
{
    private const string Known = "var a = RSA.Create(2048);\n";

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private string BaselinePath => temp.File("known/pqc-ready.baseline.json");

    private string OutputPath(string file) => Path.Combine(temp.Path, "out", file);

    private async Task<(int ExitCode, string Console, string Error)> ScanAsync(
        string body, bool write = false, bool includeHidden = false, bool failOnPartial = false, ICodeAnalyzer? analyzer = null)
    {
        File.WriteAllText(temp.File("app/App.cs"), $"using System.Security.Cryptography;\nclass App {{ void M() {{\n{body}}} }}\n");
        using var console = new StringWriter();
        using var error = new StringWriter();
        var options = new ScanOptions(
            Path.Combine(temp.Path, "app"), Path.Combine(temp.Path, "out"), Sarif: true, IncludeHidden: includeHidden, FailOnPartial: failOnPartial,
            Sources: new SourcesOptions(NetFrameworkTarget.Default, []),
            Baseline: write ? null : BaselinePath, WriteBaseline: write ? BaselinePath : null);
        var exitCode = await new ScanRunner(console, error, TimeProvider.System, analyzer).RunAsync(options, TestContext.Current.CancellationToken);
        return (exitCode, console.ToString(), error.ToString());
    }

    private List<string> SarifRules() =>
        [.. SarifWriter.Deserialize(File.ReadAllText(OutputPath(ScanRunner.SarifFile))).Runs[0].Results.Select(r => r.RuleId)];

    [Fact]
    public async Task Writing_a_baseline_passes_and_names_the_file()
    {
        var (exitCode, console, error) = await ScanAsync(Known, write: true);

        Assert.True(exitCode == ExitCodes.Success, error);
        Assert.Contains("pqc-ready.baseline.json", console, StringComparison.Ordinal);
        Assert.Contains("PQC001", console, StringComparison.Ordinal);
        var json = File.ReadAllText(BaselinePath);
        Assert.Contains("\"path\": \"App.cs\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain(temp.Path, json, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Known_findings_pass_after_their_lines_move_and_stay_in_the_inventory()
    {
        await ScanAsync(Known, write: true);

        var (exitCode, console, error) = await ScanAsync("\n\n\n" + Known);

        Assert.True(exitCode == ExitCodes.Success, error);
        Assert.Contains("No new findings.", console, StringComparison.Ordinal);
        Assert.Contains("Baseline: 2 known findings not shown", console, StringComparison.Ordinal);
        Assert.Empty(SarifRules());
        Assert.Contains("algorithm:RSA-2048", File.ReadAllText(OutputPath(ScanRunner.CbomFile)), StringComparison.Ordinal);
        Assert.Contains("PQC001", File.ReadAllText(OutputPath(ScanRunner.MarkdownFile)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_finding_fails_and_is_the_only_one_shown()
    {
        await ScanAsync(Known, write: true);

        var (exitCode, console, _) = await ScanAsync(Known + "var b = DSA.Create();\n");

        Assert.Equal(ExitCodes.FindingsAtOrAboveThreshold, exitCode);
        Assert.Equal(["PQC007"], SarifRules());
        Assert.Equal("error", Assert.Single(SarifWriter.Deserialize(File.ReadAllText(OutputPath(ScanRunner.SarifFile))).Runs[0].Results).Level);
        Assert.Contains("DSA", console, StringComparison.Ordinal);
        Assert.DoesNotContain("RSA", console, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hidden_findings_are_recorded_so_include_hidden_later_shows_no_old_ones()
    {
        await ScanAsync(Known + "var h = SHA1.Create();\n", write: true);

        var (exitCode, console, error) = await ScanAsync(Known + "var h = SHA1.Create();\n", includeHidden: true);

        Assert.True(exitCode == ExitCodes.Success, error);
        Assert.DoesNotContain("PQC011", console, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_fixed_finding_is_reported_so_the_baseline_can_shrink()
    {
        await ScanAsync(Known, write: true);

        var (_, console, _) = await ScanAsync(string.Empty);

        Assert.Contains("2 no longer found", console, StringComparison.Ordinal);
    }

    // A project that did not load has no findings, which is not the same as having fixed them.
    [Fact]
    public async Task A_partial_scan_does_not_call_missing_findings_gone()
    {
        await ScanAsync(Known, write: true);

        var (_, console, _) = await ScanAsync("Missing.Library.Call();\n");

        Assert.Contains("Scan is partial", console, StringComparison.Ordinal);
        Assert.Contains("Baseline: 0 known findings not shown", console, StringComparison.Ordinal);
        Assert.DoesNotContain("no longer found", console, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_incomplete_scan_does_not_replace_the_baseline()
    {
        File.WriteAllText(BaselinePath, "old");

        var (exitCode, _, error) = await ScanAsync(Known, write: true, analyzer: new FailedAnalyzer());

        Assert.Equal(ExitCodes.IncompleteScan, exitCode);
        Assert.Equal("old", File.ReadAllText(BaselinePath));
        Assert.Contains("baseline not written", error, StringComparison.Ordinal);
    }

    private sealed class FailedAnalyzer : ICodeAnalyzer
    {
        public Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken) =>
            Task.FromResult(new CodeAnalysisResult([], ["App: broken"], [], ScanCoverage.Empty));
    }
}
