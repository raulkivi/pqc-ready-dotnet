using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public class SarifWriterTests
{
    [Fact]
    public void Sarif_schema_rejects_a_log_without_a_tool()
    {
        Assert.False(SchemaValidator.ValidateSarif("""{"version":"2.1.0","runs":[{"results":[]}]}""").IsValid);
    }

    [Fact]
    public void Round_trips_through_the_records()
    {
        var findings = SampleScan.Create().Findings;
        var json = SarifWriter.Serialize(SarifWriter.Build(findings, "pqc-ready", "0.1.0-test"));
        var log = SarifWriter.Deserialize(json);

        Assert.Equal("2.1.0", log.Version);
        Assert.Equal(SarifWriter.SchemaUri, log.Schema);
        var run = Assert.Single(log.Runs);
        Assert.Equal("pqc-ready", run.Tool.Driver.Name);
        Assert.Equal("0.1.0-test", run.Tool.Driver.Version);
        Assert.Equal(findings.Count, run.Results.Count);
        Assert.Equal(findings.Select(f => f.RuleId).Distinct().Order(StringComparer.Ordinal), run.Tool.Driver.Rules.Select(r => r.Id));
        Assert.All(run.Tool.Driver.Rules, r => Assert.EndsWith($"/docs/rules/{r.Id}.md", r.HelpUri, StringComparison.Ordinal));
    }

    [Fact]
    public void Code_results_have_relative_uri_and_region()
    {
        var log = SarifWriter.Build(SampleScan.Create().Findings, "pqc-ready", "0.1.0-test");
        var result = log.Runs[0].Results.First(r => r.RuleId == "PQC004");
        var location = Assert.Single(result.Locations).PhysicalLocation;
        Assert.Equal("warning", result.Level);
        Assert.Equal("src/App/Program.cs", location.ArtifactLocation.Uri);
        Assert.Equal(15, location.Region!.StartLine);
        Assert.Equal(9, location.Region.StartColumn);
        Assert.False(string.IsNullOrEmpty(result.Message.Text));
    }

    [Fact]
    public void File_results_have_no_region()
    {
        var log = SarifWriter.Build(SampleScan.Create().Findings, "pqc-ready", "0.1.0-test");
        var result = log.Runs[0].Results.First(r => r.Locations[0].PhysicalLocation.ArtifactLocation.Uri == "keys/legacy.key");
        Assert.Null(result.Locations[0].PhysicalLocation.Region);
    }

    [Theory]
    [InlineData(FindingSeverity.Error, "error")]
    [InlineData(FindingSeverity.Warning, "warning")]
    [InlineData(FindingSeverity.Info, "note")]
    [InlineData(FindingSeverity.Hidden, "none")]
    public void Level_follows_severity(FindingSeverity severity, string level) =>
        Assert.Equal(level, SarifWriter.Level(severity));
}
