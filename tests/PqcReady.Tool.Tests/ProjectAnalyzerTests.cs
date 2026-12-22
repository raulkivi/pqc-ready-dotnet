using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Text;
using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class ProjectAnalyzerTests
{
    private const string Source = """
        using System.Security.Cryptography;
        public static class C { public static void M() { using var rsa = RSA.Create(); } }
        """;

    [Theory]
    [InlineData("none")]
    [InlineData("silent")]
    public async Task A_rule_turned_off_in_editorconfig_stays_in_the_inventory_as_hidden(string severity)
    {
        var findings = await AnalyzeAsync($"root = true\n[*.cs]\ndotnet_diagnostic.PQC001.severity = {severity}\n");

        var finding = Assert.Single(findings, f => f.RuleId == RuleIds.PQC001);
        Assert.Equal(FindingSeverity.Hidden, finding.Severity);
    }

    [Fact]
    public async Task A_rule_turned_off_in_a_global_config_stays_in_the_inventory_as_hidden()
    {
        var findings = await AnalyzeAsync("is_global = true\ndotnet_diagnostic.PQC001.severity = none\n", ".globalconfig");

        var finding = Assert.Single(findings, f => f.RuleId == RuleIds.PQC001);
        Assert.Equal(FindingSeverity.Hidden, finding.Severity);
    }

    [Fact]
    public async Task A_rule_in_NoWarn_stays_in_the_inventory_as_hidden()
    {
        var findings = await AnalyzeAsync("root = true\n", noWarn: RuleIds.PQC001);

        var finding = Assert.Single(findings, f => f.RuleId == RuleIds.PQC001);
        Assert.Equal(FindingSeverity.Hidden, finding.Severity);
    }

    [Fact]
    public async Task A_severity_raised_in_editorconfig_is_kept()
    {
        var findings = await AnalyzeAsync("root = true\n[*.cs]\ndotnet_diagnostic.PQC001.severity = error\n");

        var finding = Assert.Single(findings, f => f.RuleId == RuleIds.PQC001);
        Assert.Equal(FindingSeverity.Error, finding.Severity);
    }

    // This finding needs the whole compilation, so it exists only if the host runs compilation-end actions.
    [Theory]
    [InlineData("suggestion", FindingSeverity.Info)]
    [InlineData("none", FindingSeverity.Hidden)]
    public async Task A_key_size_passed_to_a_helper_is_found_with_the_configured_severity(string severity, FindingSeverity expected)
    {
        const string Helper = """
            using System.Security.Cryptography;
            public static class C { static RSA New(int bits) => RSA.Create(bits); public static void M() => New(1024); }
            """;

        var findings = await AnalyzeAsync($"root = true\n[*.cs]\ndotnet_diagnostic.PQC010.severity = {severity}\n", source: Helper);

        var finding = Assert.Single(findings, f => f.RuleId == RuleIds.PQC010);
        Assert.Equal((1024, 2), (finding.Use.KeySizeBits, finding.Location.Line));
        Assert.Equal(expected, finding.Severity);
    }

    private static async Task<IReadOnlyList<LocatedFinding>> AnalyzeAsync(
        string config, string configName = ".editorconfig", string? noWarn = null, string source = Source)
    {
        var root = Path.Combine(Path.GetTempPath(), "pqc-ready-project");
        using var workspace = new AdhocWorkspace();
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!)
            .Split(Path.PathSeparator)
            .Select(path => MetadataReference.CreateFromFile(path));
        var project = workspace
            .AddProject("P", LanguageNames.CSharp)
            .WithCompilationOptions(new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary)
                .WithSpecificDiagnosticOptions(noWarn is null ? [] : [new(noWarn, ReportDiagnostic.Suppress)]))
            .AddMetadataReferences(references)
            .AddDocument("C.cs", SourceText.From(source), filePath: Path.Combine(root, "C.cs")).Project
            .AddAnalyzerConfigDocument(configName, SourceText.From(config), filePath: Path.Combine(root, configName)).Project;
        var analyzer = new ProjectAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers(), new DiagnosticFindingFactory(root));

        var analysis = await analyzer.AnalyzeAsync(project, CancellationToken.None);

        return analysis!.Findings;
    }
}
