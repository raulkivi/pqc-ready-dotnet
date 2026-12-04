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
        Assert.Equal(Directory.GetCurrentDirectory(), options.OutputDirectory);
        Assert.Null(options.FilesRoot);
        Assert.Equal(temp.Path, options.FilesDirectory);
    }

    [Fact]
    public void Fail_on_partial_is_off_by_default_and_binds_when_given()
    {
        var (defaultCommand, defaultResult) = Parse(project);
        Assert.False(defaultCommand.Bind(defaultResult).FailOnPartial);

        var (command, result) = Parse(project, "--fail-on-partial");

        Assert.Empty(result.Errors);
        Assert.True(command.Bind(result).FailOnPartial);
    }

    [Fact]
    public void Files_root_overrides_the_project_directory()
    {
        var root = Path.Combine(temp.Path, "repo");
        Directory.CreateDirectory(root);
        var (command, result) = Parse(project, "--files-root", root);

        Assert.Empty(result.Errors);
        var options = command.Bind(result);
        Assert.Equal(root, options.FilesRoot);
        Assert.Equal(root, options.FilesDirectory);
    }

    [Fact]
    public void Help_shows_no_machine_specific_default_for_the_output_directory()
    {
        var command = new ScanCommand((_, _) => Task.FromResult(0));
        var root = new RootCommand { command.Command };
        using var help = new StringWriter();

        root.Parse(["scan", "--help"]).Invoke(new InvocationConfiguration { Output = help });

        Assert.Contains("--files-root", help.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Directory.GetCurrentDirectory(), help.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(command.Command.Options, o => o.Name is "--output" or "--files-root" && o.HasDefaultValue);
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

    [Fact]
    public void Rejects_a_missing_files_root() =>
        Assert.NotEmpty(Parse(project, "--files-root", Path.Combine(temp.Path, "missing")).Result.Errors);

    [Theory]
    [InlineData("--cbom-version", "1.5")]
    [InlineData("--fail-on", "everything")]
    public void Rejects_unknown_values(string option, string value) =>
        Assert.NotEmpty(Parse(project, option, value).Result.Errors);

    [Fact]
    public void Accepts_a_slnx_target_and_binds_verbose()
    {
        var slnx = temp.File("App.slnx");
        File.WriteAllText(slnx, "<Solution />");

        var (command, result) = Parse(slnx, "--verbose");

        Assert.Empty(result.Errors);
        Assert.True(command.Bind(result).Verbose);
    }

    [Fact]
    public void Help_documents_include_hidden_scope_and_every_exit_code()
    {
        var command = new ScanCommand((_, _) => Task.FromResult(0)).Command;

        var includeHidden = command.Options.Single(o => o.Name == "--include-hidden").Description!;
        Assert.Contains("the CBOM and Markdown always include them", includeHidden, StringComparison.Ordinal);
        var exitCodes = command.Description!;
        foreach (var line in new[] { "0 ", "1 ", "2 ", "3 ", "4 " })
        {
            Assert.Contains("\n  " + line, exitCodes, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Rejects_a_missing_or_wrong_target()
    {
        Assert.NotEmpty(Parse(Path.Combine(temp.Path, "missing.csproj")).Result.Errors);
        var text = temp.File("readme.txt");
        File.WriteAllText(text, string.Empty);
        Assert.NotEmpty(Parse(text).Result.Errors);
    }
}
