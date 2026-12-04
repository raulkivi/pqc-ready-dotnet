using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

public sealed class ConfigFileScannerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Theory]
    [InlineData("web.config", true)]
    [InlineData("Web.Config", true)]
    [InlineData("app.config", true)]
    [InlineData("MyApp.exe.config", true)]
    [InlineData("Lib.DLL.CONFIG", true)]
    [InlineData("web.Release.config", false)]
    [InlineData("nuget.config", false)]
    [InlineData("data.xml", false)]
    public void Recognizes_the_framework_config_file_names(string name, bool expected) =>
        Assert.Equal(expected, ConfigFileScanner.IsConfigFile(name));

    [Fact]
    public void Malformed_xml_is_a_problem_not_an_exception()
    {
        File.WriteAllText(temp.File("web.config"), "<configuration><machineKey validation=\"SHA1\"");

        var scan = ConfigFileScanner.Scan(Path.Combine(temp.Path, "web.config"));

        Assert.Empty(scan.Uses);
        Assert.Contains("not well-formed XML", scan.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_doctype_is_ignored_rather_than_expanded()
    {
        File.WriteAllText(temp.File("web.config"), "<!DOCTYPE c [<!ENTITY a \"b\">]><configuration><system.web><machineKey validation=\"SHA1\"/></system.web></configuration>");

        var scan = ConfigFileScanner.Scan(Path.Combine(temp.Path, "web.config"));

        Assert.Null(scan.Problem);
        Assert.Single(scan.Uses);
    }
}
