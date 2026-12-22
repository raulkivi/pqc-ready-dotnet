using System.Text.Json.Nodes;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Text;
using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

/// <summary>A scan with a user catalog, over an old-style application that calls crypto wrappers in a library it has only as a DLL.</summary>
public sealed class UserCatalogScanTests : IDisposable
{
    private const string Catalog =
        """
        <pqcReadyCatalog version="1">
          <api type="Acme.Keys" method="NewRsa" algorithm="RSA" keyBits="bits" />
          <api type="Acme.Cipher" constructor="true" algorithm="3DES" />
        </pqcReadyCatalog>
        """;

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private string Write(string name, string text)
    {
        var path = temp.File(name);
        File.WriteAllText(path, text);
        return path;
    }

    private async Task<string> WrapperLibraryAsync()
    {
        const string Source = "namespace Acme { public static class Keys { public static object NewRsa(int bits) { return null; } } public class Cipher { } }";
        var folder = await ReferencePack.Net48.ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken);
        var library = CSharpCompilation.Create(
            "Acme.Crypto",
            [CSharpSyntaxTree.ParseText(Source, cancellationToken: TestContext.Current.CancellationToken)],
            [MetadataReference.CreateFromFile(Path.Combine(folder, "mscorlib.dll"))],
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        var path = temp.File("lib/Acme.Crypto.dll");
        var emitted = library.Emit(path, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(emitted.Success, string.Join('\n', emitted.Diagnostics));
        return path;
    }

    private async Task<(int ExitCode, string Error, string Output)> ScanAsync(IReadOnlyList<string>? catalogs, FailOn failOn = FailOn.None)
    {
        Write("app/App.cs", "class App {\n  object A() { return Acme.Keys.NewRsa(1024); }\n  object B() { return new Acme.Cipher(); }\n}");
        var library = await WrapperLibraryAsync();
        var output = temp.File("out/x");
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        var exitCode = await new ScanRunner(stdout, stderr, TimeProvider.System).RunAsync(
            new ScanOptions(
                Path.Combine(temp.Path, "app"), output, CbomVersion.V1_7, Sarif: true, failOn, IncludeHidden: true,
                Sources: new SourcesOptions(NetFrameworkTarget.Default, [library]), Catalogs: catalogs),
            TestContext.Current.CancellationToken);
        return (exitCode, stderr.ToString(), output);
    }

    [Fact]
    public async Task Wrappers_in_a_library_are_reported_and_marked_in_every_output()
    {
        var (exitCode, error, output) = await ScanAsync([Write(UserCatalog.FileName, Catalog)], FailOn.QuantumVulnerable);

        Assert.True(exitCode == ExitCodes.FindingsAtOrAboveThreshold, error);
        Assert.DoesNotContain("catalog", error, StringComparison.Ordinal);
        var results = SarifWriter.Deserialize(File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile))).Runs[0].Results;
        Assert.Equal(
            [("PQC001", 2), ("PQC010", 2), ("PQC014", 3)],
            results.Select(r => (r.RuleId, r.Locations[0].PhysicalLocation.Region!.StartLine)));

        var markdown = File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile));
        Assert.Contains("## Found through your catalog\n", markdown, StringComparison.Ordinal);
        Assert.Contains("| PQC014 | 3DES | App.cs | 3 |", markdown, StringComparison.Ordinal);

        var cbom = File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile));
        var valid = SchemaValidator.Validate("bom-1.7.schema.json", cbom);
        Assert.True(valid.IsValid, SchemaValidator.Errors(valid));
        var properties = JsonNode.Parse(cbom)!["components"]!.AsArray().Single(c => (string?)c!["bom-ref"] == "algorithm:RSA-1024")!["properties"]!.AsArray();
        Assert.Contains(properties, p => (string?)p!["name"] == "pqc:finding.1.source" && (string?)p["value"] == "user-catalog");
    }

    [Fact]
    public async Task Without_a_catalog_nothing_is_reported_or_marked()
    {
        var (exitCode, error, output) = await ScanAsync(null, FailOn.NotCnsa2);

        Assert.True(exitCode == ExitCodes.Success, error);
        Assert.DoesNotContain("your catalog", File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_entry_that_matches_nothing_is_a_warning()
    {
        var file = Write(
            UserCatalog.FileName,
            """
            <pqcReadyCatalog version="1">
              <api type="Acme.Keys" method="NewRsa" algorithm="RSA" keyBits="size" />
              <api type="Acme.Typo" method="NewRsa" algorithm="RSA" />
            </pqcReadyCatalog>
            """);

        var (_, error, _) = await ScanAsync([file]);

        Assert.Contains($"{UserCatalog.FileName}(2): no overload has an int parameter \"size\"", error, StringComparison.Ordinal);
        Assert.Contains($"{UserCatalog.FileName}(3): type Acme.Typo is not in any scanned project", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Several_catalogs_count_together()
    {
        var first = Write("a/" + UserCatalog.FileName, "<pqcReadyCatalog version=\"1\"><api type=\"Acme.Keys\" method=\"NewRsa\" algorithm=\"RSA\" /></pqcReadyCatalog>");
        var second = Write("b/" + UserCatalog.FileName, "<pqcReadyCatalog version=\"1\"><api type=\"Acme.Cipher\" constructor=\"true\" algorithm=\"3DES\" /></pqcReadyCatalog>");

        var (_, _, output) = await ScanAsync([first, second]);

        Assert.Equal(["PQC001", "PQC014"], SarifWriter.Deserialize(File.ReadAllText(Path.Combine(output, ScanRunner.SarifFile))).Runs[0].Results.Select(r => r.RuleId));
    }

    [Fact]
    public async Task A_catalog_that_the_project_and_the_command_line_both_name_counts_once()
    {
        const string Broken = "<pqcReadyCatalog version=\"1\"><api type=\"Keys\" method=\"New\" algorithm=\"RSA\" />\n<api type=\"Keys\" method=\"Old\" algorithm=\"RSA\" /></pqcReadyCatalog>";
        var file = Write(UserCatalog.FileName, Broken);
        using var workspace = new AdhocWorkspace();
        var project = workspace.AddProject("P", LanguageNames.CSharp)
            .WithCompilationOptions(new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary))
            .AddMetadataReference(MetadataReference.CreateFromFile(typeof(object).Assembly.Location))
            .AddDocument("C.cs", "public static class Keys { public static object New() => null; static object M() => New(); }", filePath: temp.File("C.cs")).Project
            .AddAdditionalDocument(UserCatalog.FileName, SourceText.From(Broken), filePath: file).Project;
        var analyzer = new ProjectAnalyzer(AnalyzerDiscovery.FromPqcReadyAnalyzers(), new DiagnosticFindingFactory(temp.Path), new UserCatalogFiles([file]));

        var analysis = await analyzer.AnalyzeAsync(project, TestContext.Current.CancellationToken);

        var finding = Assert.Single(analysis!.Findings);
        Assert.Equal((RuleIds.PQC001, true), (finding.RuleId, finding.IsFromUserCatalog));
        Assert.Contains("(2): Keys has no method \"Old\"", Assert.Single(analysis.Warnings), StringComparison.Ordinal);
    }
}
