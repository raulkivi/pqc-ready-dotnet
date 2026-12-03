using System.CommandLine;
using PqcReady.Tool.Commands;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class ScanCommandTests : IDisposable
{
    private readonly TempDirectory temp = new();
    private readonly string project;

    public ScanCommandTests()
    {
        project = temp.File("App.csproj");
        File.WriteAllText(project, "<Project />");
    }

    public void Dispose() => temp.Dispose();

    private static (ScanCommand Command, ParseResult Result) Parse(params string[] args)
    {
        var command = new ScanCommand((_, _) => Task.FromResult(0));
        var root = new RootCommand { command.Command };
        return (command, root.Parse(["scan", .. args]));
    }

    [Fact]
    public void Defaults_to_cbom_17_and_failing_on_quantum_vulnerable()
    {
        var (command, result) = Parse(project);

        Assert.Empty(result.Errors);
        var options = command.Bind(result);
        Assert.Equal(project, options.TargetPath);
        Assert.Equal(CbomVersion.V1_7, options.CbomVersion);
        Assert.Equal(FailOn.QuantumVulnerable, options.FailOn);
        Assert.False(options.Sarif);
        Assert.False(options.IncludeHidden);
    }

    [Fact]
    public void Binds_every_option()
    {
        var output = Path.Combine(temp.Path, "out");
        var (command, result) = Parse(project, "--output", output, "--cbom-version", "1.6", "--sarif", "--fail-on", "not-cnsa2", "--include-hidden");

        Assert.Empty(result.Errors);
        Assert.Equal(
            new ScanOptions(project, output, CbomVersion.V1_6, Sarif: true, FailOn.NotCnsa2, IncludeHidden: true),
            command.Bind(result));
    }

    [Theory]
    [InlineData("--cbom-version", "1.5")]
    [InlineData("--fail-on", "everything")]
    public void Rejects_unknown_values(string option, string value) =>
        Assert.NotEmpty(Parse(project, option, value).Result.Errors);

    [Fact]
    public void Rejects_a_missing_or_wrong_target()
    {
        Assert.NotEmpty(Parse(Path.Combine(temp.Path, "missing.csproj")).Result.Errors);
        var text = temp.File("readme.txt");
        File.WriteAllText(text, string.Empty);
        Assert.NotEmpty(Parse(text).Result.Errors);
    }
}
