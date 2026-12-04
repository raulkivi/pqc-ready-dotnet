using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public class SarifWriterTests
{
    private static readonly IReadOnlyDictionary<string, string> Titles = AnalyzerDiscovery.RuleTitles(AnalyzerDiscovery.FromPqcReadyAnalyzers());

    private static SarifLog Build() => SarifWriter.Build(SampleScan.Create().Findings, "pqc-ready", "0.1.0-test", Titles);

    [Fact]
    public void Sarif_schema_rejects_a_log_without_a_tool()
    {
        Assert.False(SchemaValidator.ValidateSarif("""{"version":"2.1.0","runs":[{"results":[]}]}""").IsValid);
    }

    [Fact]
    public void Round_trips_through_the_records()
    {
        var findings = SampleScan.Create().Findings;
        var json = SarifWriter.Serialize(SarifWriter.Build(findings, "pqc-ready", "0.1.0-test", Titles));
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
        var log = Build();
        var result = log.Runs[0].Results.First(r => r.RuleId == "PQC004");
        var location = Assert.Single(result.Locations).PhysicalLocation;
        Assert.Equal("warning", result.Level);
        Assert.Equal("src/App/Program.cs", location.ArtifactLocation.Uri);
        Assert.Equal(SarifWriter.SourceRoot, location.ArtifactLocation.UriBaseId);
        Assert.Equal(15, location.Region!.StartLine);
        Assert.Equal(9, location.Region.StartColumn);
        Assert.False(string.IsNullOrEmpty(result.Message.Text));
    }

    [Fact]
    public void File_results_have_no_region()
    {
        var log = Build();
        var result = log.Runs[0].Results.First(r => r.Locations[0].PhysicalLocation.ArtifactLocation.Uri == "keys/legacy.key");
        Assert.Null(result.Locations[0].PhysicalLocation.Region);
    }

    [Fact]
    public void Rule_short_description_is_the_descriptor_title_not_the_classification()
    {
        var rules = Build().Runs[0].Tool.Driver.Rules.ToDictionary(r => r.Id, r => r.ShortDescription.Text);

        Assert.Equal("Quantum-vulnerable asymmetric algorithm", rules[RuleIds.PQC001]);
        Assert.Equal("Certificate request uses a quantum-vulnerable key", rules[RuleIds.PQC002]);
        Assert.Equal("RSA modulus below 3072 bits", rules[RuleIds.PQC010]);
    }

    [Fact]
    public void Rule_without_a_descriptor_falls_back_to_the_classification_title()
    {
        var log = SarifWriter.Build(SampleScan.Create().Findings, "pqc-ready", "0.1.0-test", new Dictionary<string, string>());

        Assert.Equal("Quantum-vulnerable", log.Runs[0].Tool.Driver.Rules.Single(r => r.Id == RuleIds.PQC001).ShortDescription.Text);
    }

    [Fact]
    public void Run_declares_the_source_root_base_without_an_absolute_path()
    {
        var json = SarifWriter.Serialize(Build());
        var run = System.Text.Json.Nodes.JsonNode.Parse(json)!["runs"]![0]!;
        var root = run["originalUriBaseIds"]!["%SRCROOT%"]!;

        Assert.Null(root["uri"]);
        Assert.False(string.IsNullOrEmpty((string?)root["description"]!["text"]));
        Assert.True(SchemaValidator.ValidateSarif(json).IsValid, SchemaValidator.Errors(SchemaValidator.ValidateSarif(json)));
    }

    [Theory]
    [InlineData(FindingSeverity.Error, "error")]
    [InlineData(FindingSeverity.Warning, "warning")]
    [InlineData(FindingSeverity.Info, "note")]
    [InlineData(FindingSeverity.Hidden, "none")]
    public void Level_follows_severity(FindingSeverity severity, string level) =>
        Assert.Equal(level, SarifWriter.Level(severity));

    [Fact]
    public void A_run_time_algorithm_name_is_a_note_with_its_rule_and_location()
    {
        var log = SarifWriter.Build([SampleScan.RuntimeName("src/App/Program.cs", 30)], "pqc-ready", "0.1.0-test", Titles);

        var result = Assert.Single(log.Runs[0].Results);
        Assert.Equal(RuleIds.PQC005, result.RuleId);
        Assert.Equal("note", result.Level);
        Assert.Equal(30, Assert.Single(result.Locations).PhysicalLocation.Region!.StartLine);
        Assert.Equal("Algorithm chosen by name at run time", Assert.Single(log.Runs[0].Tool.Driver.Rules).ShortDescription.Text);
    }
}
