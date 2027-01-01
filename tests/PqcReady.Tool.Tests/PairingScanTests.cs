using System.Text.Json.Nodes;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public sealed class PairingScanTests : IDisposable
{
    // The stub stands for the library: the analyzer finds the type by its name.
    private const string Library =
        """
        namespace CkzgLib
        {
            public static class Ckzg { public static bool VerifyKzgProof() => true; }
        }
        """;

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Theory]
    [InlineData(FailOn.QuantumVulnerable, ExitCodes.FindingsAtOrAboveThreshold)]
    [InlineData(FailOn.None, ExitCodes.Success)]
    public async Task A_scan_reports_a_pairing_as_an_error(FailOn failOn, int expected)
    {
        File.WriteAllText(temp.File("app/Library.cs"), Library);
        File.WriteAllText(temp.File("app/App.cs"), "class App { bool Check() { return CkzgLib.Ckzg.VerifyKzgProof(); } }");
        var output = temp.File("out/x");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();

        var exitCode = await new ScanRunner(stdout, stderr, TimeProvider.System).RunAsync(
            new ScanOptions(
                Path.Combine(temp.Path, "app"), output, CbomVersion.V1_7, Sarif: true, failOn,
                Sources: new SourcesOptions(NetFrameworkTarget.Default, [])),
            TestContext.Current.CancellationToken);

        Assert.True(expected == exitCode, stderr.ToString());
        var result = Assert.Single(SarifWriter.Deserialize(File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile))).Runs[0].Results);
        Assert.Equal(("PQC008", "error"), (result.RuleId, result.Level));

        var cbom = File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile));
        var valid = SchemaValidator.Validate("bom-1.7.schema.json", cbom);
        Assert.True(valid.IsValid, SchemaValidator.Errors(valid));
        var component = Assert.Single(JsonNode.Parse(cbom)!["components"]!.AsArray(), c => (string?)c!["bom-ref"] == "algorithm:Pairing");
        var algorithm = component!["cryptoProperties"]!["algorithmProperties"]!;
        Assert.Equal("other", (string?)algorithm["primitive"]);
        Assert.Null(algorithm["algorithmFamily"]);
        Assert.Equal(0, (int?)algorithm["nistQuantumSecurityLevel"]);
        Assert.Contains("PQC008", File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
    }
}
