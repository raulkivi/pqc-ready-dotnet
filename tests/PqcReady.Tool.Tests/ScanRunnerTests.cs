using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

[Collection(MsBuildCollection.Name)]
public sealed class ScanRunnerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private async Task<(int ExitCode, string Output)> RunAsync(ScanOptions options)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await new ScanRunner(output, error, TimeProvider.System).RunAsync(options, CancellationToken.None);
        return (exitCode, output.ToString());
    }

    private static string LegacyProject => Path.Combine(RepositoryRoot.Find(), "samples", "Legacy", "Legacy.csproj");

    [Theory]
    [InlineData(CbomVersion.V1_7, "bom-1.7.schema.json")]
    [InlineData(CbomVersion.V1_6, "bom-1.6.schema.json")]
    public async Task Writes_schema_valid_outputs_for_the_legacy_sample(CbomVersion version, string schema)
    {
        var (exitCode, output) = await RunAsync(new ScanOptions(LegacyProject, temp.Path, version, Sarif: true, FailOn.None, IncludeHidden: true));

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("PQC001", output, StringComparison.Ordinal);
        var cbom = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile));
        var result = SchemaValidator.Validate(schema, cbom);
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
        Assert.StartsWith("# PQC readiness: Legacy", File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
        Assert.NotEmpty(SarifWriter.Deserialize(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile))).Runs[0].Results);
    }

    [Fact]
    public async Task Writes_a_sarif_log_that_is_valid_against_the_sarif_210_schema()
    {
        await RunAsync(new ScanOptions(LegacyProject, temp.Path, CbomVersion.V1_7, Sarif: true, FailOn.None, IncludeHidden: true));

        var result = SchemaValidator.ValidateSarif(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile)));
        Assert.True(result.IsValid, SchemaValidator.Errors(result));
    }

    [Fact]
    public async Task Markdown_and_console_summaries_list_merged_rules_separately()
    {
        var (_, output) = await RunAsync(new ScanOptions(LegacyProject, temp.Path, CbomVersion.V1_7, Sarif: false, FailOn.None, IncludeHidden: true));

        var markdown = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.MarkdownFile));
        foreach (var text in new[] { output, markdown })
        {
            Assert.Matches(@"PQC001\s*\|?\s*RSA", text);
            Assert.Matches(@"PQC010\s*\|?\s*RSA", text);
        }
    }

    [Fact]
    public async Task Cbom_bom_refs_for_the_legacy_sample_are_exactly_the_sized_algorithms()
    {
        await RunAsync(new ScanOptions(LegacyProject, temp.Path, CbomVersion.V1_7, Sarif: false, FailOn.None, IncludeHidden: true));

        var refs = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)))!["components"]!
            .AsArray().Select(c => (string)c!["bom-ref"]!).ToList();
        Assert.Equal(
            [
                "algorithm:AES-128", "algorithm:ECDSA-P-256", "algorithm:ML-DSA-87", "algorithm:ML-KEM-512",
                "algorithm:RSA-2048", "algorithm:SHA-256", "protocol:TLS-1.2",
            ],
            refs.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Fails_on_quantum_vulnerable_findings_by_default()
    {
        var (exitCode, _) = await RunAsync(new ScanOptions(LegacyProject, temp.Path));

        Assert.Equal(ExitCodes.FindingsAtOrAboveThreshold, exitCode);
        Assert.False(File.Exists(Path.Combine(temp.Path, ScanRunner.SarifFile)));
    }
}
