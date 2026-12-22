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
    public void Signatures_is_off_when_absent()
    {
        var (command, result) = Parse(project);

        Assert.Null(command.Bind(result).Signatures);
    }

    [Fact]
    public void Signatures_without_a_value_means_discovery()
    {
        var (command, result) = Parse(project, "--signatures");

        Assert.Empty(result.Errors);
        var signatures = command.Bind(result).Signatures;
        Assert.NotNull(signatures);
        Assert.Null(signatures.Path);
    }

    [Fact]
    public void Signatures_with_an_existing_directory_binds_its_full_path()
    {
        var (command, result) = Parse(project, "--signatures", temp.Path);

        Assert.Empty(result.Errors);
        Assert.Equal(temp.Path, command.Bind(result).Signatures?.Path);
    }

    [Fact]
    public void Signatures_with_a_missing_path_is_a_usage_error()
    {
        var (_, result) = Parse(project, "--signatures", "/no/such/path");

        Assert.NotEmpty(result.Errors);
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

    [Fact]
    public void Without_from_sources_there_are_no_source_options()
    {
        var (command, result) = Parse(project);

        Assert.Null(command.Bind(result).Sources);
    }

    [Fact]
    public void From_sources_takes_a_directory_and_defaults_to_net48_without_references()
    {
        var (command, result) = Parse(temp.Path, "--from-sources");

        Assert.Empty(result.Errors);
        var options = command.Bind(result);
        Assert.Equal(temp.Path, options.TargetPath);
        Assert.Equal(NetFrameworkTarget.Default, options.Sources!.Framework);
        Assert.Empty(options.Sources.References);
        Assert.Equal(temp.Path, options.FilesDirectory);
        Assert.Equal(Path.GetFileName(temp.Path), options.TargetName);
    }

    [Fact]
    public void From_sources_drops_a_trailing_separator_from_the_directory()
    {
        var (command, result) = Parse(temp.Path + Path.DirectorySeparatorChar, "--from-sources");

        Assert.Empty(result.Errors);
        Assert.Equal(temp.Path, command.Bind(result).TargetPath);
    }

    [Fact]
    public void Binds_the_framework_and_every_reference()
    {
        var library = temp.File("packages/Acme.1.0.0/lib/net45/Acme.dll");
        File.WriteAllText(library, string.Empty);
        var libraries = Path.Combine(temp.Path, "lib");
        Directory.CreateDirectory(libraries);

        var (command, result) = Parse(temp.Path, "--from-sources", "--framework", "net472", "--reference", library, "--reference", libraries);

        Assert.Empty(result.Errors);
        var sources = command.Bind(result).Sources!;
        Assert.Equal(NetFrameworkTarget.Find("net472"), sources.Framework);
        Assert.Equal([library, libraries], sources.References);
    }

    [Theory]
    [InlineData("net462")]
    [InlineData("net472")]
    [InlineData("net48")]
    [InlineData("net481")]
    public void Accepts_every_supported_framework(string framework) =>
        Assert.Empty(Parse(temp.Path, "--from-sources", "--framework", framework).Result.Errors);

    [Theory]
    [InlineData("net45")]
    [InlineData("net10.0")]
    public void Rejects_an_unsupported_framework(string framework) =>
        Assert.NotEmpty(Parse(temp.Path, "--from-sources", "--framework", framework).Result.Errors);

    [Fact]
    public void From_sources_rejects_a_file_or_a_missing_directory()
    {
        Assert.NotEmpty(Parse(project, "--from-sources").Result.Errors);
        Assert.NotEmpty(Parse(Path.Combine(temp.Path, "missing"), "--from-sources").Result.Errors);
    }

    [Fact]
    public void A_directory_needs_from_sources() =>
        Assert.NotEmpty(Parse(temp.Path).Result.Errors);

    [Fact]
    public void Rejects_a_missing_reference_or_one_that_is_not_a_dll()
    {
        var text = temp.File("notes.txt");
        File.WriteAllText(text, string.Empty);

        Assert.NotEmpty(Parse(temp.Path, "--from-sources", "--reference", Path.Combine(temp.Path, "missing.dll")).Result.Errors);
        Assert.NotEmpty(Parse(temp.Path, "--from-sources", "--reference", text).Result.Errors);
    }

    [Fact]
    public void Framework_and_reference_need_from_sources()
    {
        Assert.NotEmpty(Parse(project, "--framework", "net48").Result.Errors);
        Assert.NotEmpty(Parse(project, "--reference", temp.Path).Result.Errors);
    }

    [Fact]
    public void Help_names_the_from_sources_options()
    {
        var command = new ScanCommand((_, _) => Task.FromResult(0));
        var root = new RootCommand { command.Command };
        using var help = new StringWriter();

        root.Parse(["scan", "--help"]).Invoke(new InvocationConfiguration { Output = help });

        foreach (var option in new[] { "--from-sources", "--framework", "--reference" })
        {
            Assert.Contains(option, help.ToString(), StringComparison.Ordinal);
        }
    }

    private string CatalogFile(string name, string text)
    {
        var path = temp.File(name);
        File.WriteAllText(path, text);
        return path;
    }

    [Fact]
    public void Baseline_options_become_full_paths()
    {
        var file = CatalogFile("known.json", "{\"version\":1,\"findings\":[]}");

        Assert.Equal(file, Bound(project, "--baseline", file).Baseline);
        Assert.Equal(Path.GetFullPath("new.json"), Bound(project, "--write-baseline", "new.json").WriteBaseline);
        Assert.Null(Bound(project).Baseline);
        Assert.Null(Bound(project).WriteBaseline);
    }

    [Fact]
    public void A_missing_or_wrong_baseline_is_an_error_that_names_the_file()
    {
        var wrong = CatalogFile("wrong.json", "{}");

        Assert.Contains(wrong, Assert.Single(Parse(project, "--baseline", wrong).Result.Errors).Message, StringComparison.Ordinal);
        Assert.Contains("Baseline not found", Assert.Single(Parse(project, "--baseline", temp.File("none.json")).Result.Errors).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Reading_and_writing_a_baseline_in_one_scan_is_an_error()
    {
        var file = CatalogFile("known.json", "{\"version\":1,\"findings\":[]}");

        Assert.Contains("--write-baseline", Assert.Single(Parse(project, "--baseline", file, "--write-baseline", file).Result.Errors).Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Catalogs_are_repeatable_in_both_scan_modes()
    {
        var first = CatalogFile("a/pqc-ready.catalog.xml", "<pqcReadyCatalog version=\"1\" />");
        var second = CatalogFile("b/acme.pqc-ready.catalog.xml", "<pqcReadyCatalog version=\"1\" />");

        foreach (var arguments in new string[][] { [project], [temp.Path, "--from-sources"] })
        {
            var (command, result) = Parse([.. arguments, "--catalog", first, "--catalog", second]);

            Assert.Empty(result.Errors);
            Assert.Equal([first, second], command.Bind(result).Catalogs!);
        }

        Assert.Null(Bound(project).Catalogs);
    }

    private static ScanOptions Bound(params string[] arguments)
    {
        var (command, result) = Parse(arguments);
        return command.Bind(result);
    }

    // A wrong catalog must stop the scan: a scan that ignores it would look clean.
    [Fact]
    public void Rejects_a_missing_misnamed_or_wrong_catalog()
    {
        var misnamed = CatalogFile("wrappers.xml", "<pqcReadyCatalog version=\"1\" />");
        var wrong = CatalogFile("pqc-ready.catalog.xml", "<pqcReadyCatalog version=\"1\">\n<api type=\"T\" method=\"M\" algorithm=\"RSA2\" />\n<api />\n</pqcReadyCatalog>");

        string[] Errors(string path) => [.. Parse(project, "--catalog", path).Result.Errors.Select(e => e.Message)];

        Assert.Contains("not found", Assert.Single(Errors(Path.Combine(temp.Path, "missing.xml"))), StringComparison.Ordinal);
        Assert.Contains("pqc-ready.catalog.xml", Assert.Single(Errors(misnamed)), StringComparison.Ordinal);
        Assert.Equal([$"{wrong}(2): unknown algorithm \"RSA2\"; \"pqc-ready catalog\" lists the names", $"{wrong}(3): type is missing"], Errors(wrong));
    }
}
