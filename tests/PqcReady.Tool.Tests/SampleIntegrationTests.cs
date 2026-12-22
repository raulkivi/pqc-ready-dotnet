using System.Text.Json.Nodes;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

/// <summary>Scans the real sample projects end to end.</summary>
[Collection(MsBuildCollection.Name)]
public sealed class SampleIntegrationTests : IDisposable
{
    private const string SamplesPrefix = "samples/";

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private static string Cnsa2Project => Path.Combine(RepositoryRoot.Find(), "samples", "Cnsa2", "Cnsa2.csproj");

    private async Task<int> RunAsync(string target, FailOn failOn, CbomVersion version = CbomVersion.V1_7)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        return await new ScanRunner(output, error, TimeProvider.System)
            .RunAsync(new ScanOptions(target, temp.Path, version, Sarif: true, failOn, IncludeHidden: true), CancellationToken.None);
    }

    private List<string> Refs() =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)))!["components"]!
            .AsArray().Select(c => (string)c!["bom-ref"]!).Order(StringComparer.Ordinal).ToList();

    private List<(string Rule, string Uri, int Line)> SarifResults() =>
        SarifWriter.Deserialize(File.ReadAllText(Path.Combine(temp.Path, ScanRunner.SarifFile))).Runs[0].Results
            .Select(r => (r.RuleId, r.Locations[0].PhysicalLocation.ArtifactLocation.Uri, r.Locations[0].PhysicalLocation.Region?.StartLine ?? 0))
            .OrderBy(r => r.RuleId, StringComparer.Ordinal).ThenBy(r => r.Uri, StringComparer.Ordinal).ThenBy(r => r.Item3)
            .ToList();

    [Fact]
    public async Task Cnsa2_sample_has_only_the_two_quantum_vulnerable_and_the_inventory_findings()
    {
        await RunAsync(Cnsa2Project, FailOn.None);

        const string program = "samples/Cnsa2/Program.cs";
        Assert.Equal(
            [("PQC001", program, 11), ("PQC001", program, 12), ("PQC020", program, 17), ("PQC020", program, 18), ("PQC022", program, 13), ("PQC022", program, 15)],
            SarifResults());
        Assert.Equal(["algorithm:AES-256", "algorithm:ECDSA-P-384", "algorithm:ML-DSA-87", "algorithm:ML-KEM-1024", "algorithm:RSA-3072", "algorithm:SHA-384"], Refs());
    }

    [Fact]
    public async Task Visual_basic_sample_reports_the_same_rules_as_the_csharp_sample()
    {
        var root = RepositoryRoot.Find();
        await RunAsync(Path.Combine(root, "samples", "LegacyVb", "LegacyVb.vbproj"), FailOn.None);
        var vb = SarifResults().Where(r => r.Uri == "samples/LegacyVb/Program.vb").Select(r => r.Rule).Distinct().ToList();

        await RunAsync(Path.Combine(root, "samples", "Legacy", "Legacy.csproj"), FailOn.None);
        var csharp = SarifResults().Where(r => r.Uri == "samples/Legacy/Program.cs").Select(r => r.Rule).Distinct().ToList();

        Assert.NotEmpty(vb);
        Assert.Equal(csharp, vb);
    }

    [Theory]
    [InlineData(FailOn.QuantumVulnerable, ExitCodes.FindingsAtOrAboveThreshold)]
    [InlineData(FailOn.LegacyTls, ExitCodes.FindingsAtOrAboveThreshold)] // quantum-vulnerable ranks above legacy-tls
    [InlineData(FailOn.None, ExitCodes.Success)]
    public async Task Cnsa2_sample_exit_code_follows_the_fail_on_threshold(FailOn failOn, int expected)
    {
        Assert.Equal(expected, await RunAsync(Cnsa2Project, failOn));
    }

    [Fact]
    public async Task Solution_scan_covers_both_samples_and_nothing_under_tests()
    {
        var root = RepositoryRoot.Find();
        List<(string Rule, string Uri, int Line)> sarif;
        var solution = Path.Combine(root, $"pqc-ready-t8-{Guid.NewGuid():N}.sln");
        File.WriteAllText(solution, SolutionOf("samples/Legacy/Legacy.csproj", "samples/Cnsa2/Cnsa2.csproj"));
        try
        {
            await RunAsync(solution, FailOn.None);
            var cbom17 = File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile));
            var v17 = SchemaValidator.Validate("bom-1.7.schema.json", cbom17);
            Assert.True(v17.IsValid, SchemaValidator.Errors(v17));
            sarif = SarifResults();

            await RunAsync(solution, FailOn.None, CbomVersion.V1_6);
            var v16 = SchemaValidator.Validate("bom-1.6.schema.json", File.ReadAllText(Path.Combine(temp.Path, ScanRunner.CbomFile)));
            Assert.True(v16.IsValid, SchemaValidator.Errors(v16));
        }
        finally
        {
            File.Delete(solution);
        }

        var results = sarif;
        Assert.Contains(results, r => r.Uri == "samples/Legacy/Program.cs" && r.Rule == "PQC010");
        Assert.Contains(results, r => r.Uri == "samples/Cnsa2/Program.cs" && r.Rule == "PQC020");
        Assert.DoesNotContain(results, r => !r.Uri.StartsWith(SamplesPrefix, StringComparison.Ordinal));
        Assert.DoesNotContain(results, r => r.Uri.StartsWith("tests/", StringComparison.Ordinal));
    }

    private static string SolutionOf(params string[] projects)
    {
        var lines = new List<string> { "Microsoft Visual Studio Solution File, Format Version 12.00", "# Visual Studio Version 17" };
        foreach (var project in projects)
        {
            var name = Path.GetFileNameWithoutExtension(project);
            var guid = Guid.NewGuid().ToString("D").ToUpperInvariant();
            lines.Add($"Project(\"{{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}}\") = \"{name}\", \"{project}\", \"{{{guid}}}\"");
            lines.Add("EndProject");
        }

        return string.Join('\n', lines) + "\n";
    }
}
