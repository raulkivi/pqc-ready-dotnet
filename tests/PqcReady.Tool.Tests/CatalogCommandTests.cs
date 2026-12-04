using System.CommandLine;
using PqcReady.Tool.Commands;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class CatalogCommandTests
{
    private static (CatalogCommand Command, ParseResult Result) Parse(params string[] args)
    {
        var command = new CatalogCommand((_, _) => Task.FromResult(0));
        var root = new RootCommand { command.Command };
        return (command, root.Parse(["catalog", .. args]));
    }

    [Fact]
    public void Defaults_to_every_algorithm_as_text()
    {
        var (command, result) = Parse();

        Assert.Empty(result.Errors);
        Assert.Equal(new CatalogOptions(), command.Bind(result));
    }

    [Fact]
    public void Binds_every_option()
    {
        var (command, result) = Parse("RSA", "--key-size", "2048", "--curve", "P-256", "--hash-bits", "256",
            "--parameter-set", "ML-KEM-768", "--tls", "1.2", "--format", "json");

        Assert.Empty(result.Errors);
        Assert.Equal(
            new CatalogOptions("RSA", 2048, "P-256", 256, "ML-KEM-768", "1.2", CatalogFormat.Json),
            command.Bind(result));
    }

    [Theory]
    [InlineData("--key-size", "2048")]
    [InlineData("--curve", "P-256")]
    [InlineData("--hash-bits", "256")]
    [InlineData("--parameter-set", "ML-KEM-768")]
    [InlineData("--tls", "1.2")]
    public void Rejects_a_parameter_without_an_algorithm(string option, string value) =>
        Assert.NotEmpty(Parse(option, value).Result.Errors);

    [Fact]
    public void Rejects_an_unknown_format() =>
        Assert.NotEmpty(Parse("RSA", "--format", "xml").Result.Errors);

    [Fact]
    public void Rejects_a_non_numeric_size() =>
        Assert.NotEmpty(Parse("RSA", "--key-size", "big").Result.Errors);

    [Fact]
    public void Help_names_every_option()
    {
        var names = new CatalogCommand((_, _) => Task.FromResult(0)).Command.Options.Select(o => o.Name).ToArray();
        Array.Sort(names, StringComparer.Ordinal);
        Assert.Equal(
            new[] { "--curve", "--format", "--hash-bits", "--key-size", "--parameter-set", "--tls" },
            names);
    }
}
