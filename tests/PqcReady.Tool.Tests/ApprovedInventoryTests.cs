using System.Text.Json.Nodes;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>An application that uses only approved algorithms still gets an inventory, and still passes.</summary>
public sealed class ApprovedInventoryTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private async Task<(int ExitCode, string Console, JsonArray Components, string Markdown)> ScanAsync(string code)
    {
        File.WriteAllText(temp.File("app/App.cs"), $"using System.Security.Cryptography;\nclass App {{ void M() {{\n{code}\n}} }}");
        var output = temp.File("out/x");
        using var console = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await new ScanRunner(console, error, TimeProvider.System).RunAsync(
            new ScanOptions(
                Path.Combine(temp.Path, "app"), output, FailOn: FailOn.NotCnsa2, Sources: new SourcesOptions(NetFrameworkTarget.Default, [])),
            TestContext.Current.CancellationToken);
        Assert.NotEqual(ExitCodes.InternalError, exitCode);

        var cbom = File.ReadAllText(Path.Combine(output, ScanRunner.CbomFile));
        var valid = SchemaValidator.Validate("bom-1.7.schema.json", cbom);
        Assert.True(valid.IsValid, SchemaValidator.Errors(valid));
        return (exitCode, console.ToString(), JsonNode.Parse(cbom)!["components"]?.AsArray() ?? [], File.ReadAllText(Path.Combine(output, ScanRunner.MarkdownFile)));
    }

    [Fact]
    public async Task Approved_algorithms_are_in_the_cbom_and_markdown_and_never_fail_the_scan()
    {
        var (exitCode, console, components, markdown) = await ScanAsync("var a = Aes.Create(); a.KeySize = 256;\nvar h = SHA384.Create();");

        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("No findings.", console, StringComparison.Ordinal);
        Assert.Equal(["algorithm:AES-256", "algorithm:SHA-384"], components.Select(c => (string)c!["bom-ref"]!).Order(StringComparer.Ordinal));
        var properties = components[0]!["properties"]!.AsArray();
        Assert.Contains(properties, p => (string?)p!["name"] == "pqc:finding.1.classification" && (string?)p["value"] == "cnsa-approved");
        Assert.Contains("## CNSA-approved inventory", markdown, StringComparison.Ordinal);
        Assert.Contains("App.cs:3", markdown, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("<system.web><machineKey validation=\"HMACSHA512\" decryption=\"AES\" /></system.web>", "SHA-512")]
    [InlineData("<system.serviceModel><security><message algorithmSuite=\"Basic256\" /></security></system.serviceModel>", "AES-256")]
    public void An_approved_setting_in_a_config_file_is_listed(string element, string name)
    {
        var approved = Assert.Single(ConfigFixture.Approved(temp, $"<configuration>{element}</configuration>"));

        Assert.Equal(("PQC022", name), (approved.RuleId, AlgorithmNames.Name(approved.Use)));
    }

    [Fact]
    public async Task An_unknown_key_size_is_not_listed_as_approved()
    {
        var (_, _, components, _) = await ScanAsync("var a = Aes.Create(); a.Key = System.IO.File.ReadAllBytes(\"key\");");

        Assert.Empty(components);
    }
}
