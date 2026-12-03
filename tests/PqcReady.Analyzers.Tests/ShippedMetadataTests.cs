using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;

namespace PqcReady.Analyzers.Tests;

public sealed class ShippedMetadataTests
{
    private static readonly string RepoRoot = FindRepoRoot();

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !Directory.Exists(Path.Combine(dir.FullName, "docs", "rules")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("docs/rules not found above the test assembly.");
    }

    private static IEnumerable<DiagnosticDescriptor> Descriptors() =>
        typeof(DiagnosticIds).Assembly.GetTypes()
            .Where(t => !t.IsAbstract && typeof(DiagnosticAnalyzer).IsAssignableFrom(t))
            .SelectMany(t => ((DiagnosticAnalyzer)Activator.CreateInstance(t)!).SupportedDiagnostics);

    [Fact]
    public void Every_descriptor_links_to_its_own_existing_rule_page()
    {
        var descriptors = Descriptors().ToList();
        Assert.Equal(10, descriptors.Count);
        foreach (var d in descriptors)
        {
            Assert.Equal($"https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/{d.Id}.md", d.HelpLinkUri);
            Assert.True(File.Exists(Path.Combine(RepoRoot, "docs", "rules", $"{d.Id}.md")), d.Id);
        }
    }

    private static Dictionary<string, string> ReadProfile(string name)
    {
        var path = Path.Combine(RepoRoot, "src", "PqcReady.Analyzers", "profiles", $"{name}.globalconfig");
        return File.ReadAllLines(path)
            .Select(l => l.Trim())
            .Where(l => l.StartsWith("dotnet_diagnostic.", StringComparison.Ordinal))
            .Select(l => l.Split('=', 2))
            .ToDictionary(p => p[0].Trim().Split('.')[1], p => p[1].Trim());
    }

    private static string Editorconfig(DiagnosticSeverity s) => s switch
    {
        DiagnosticSeverity.Warning => "warning",
        DiagnosticSeverity.Info => "suggestion",
        DiagnosticSeverity.Hidden => "silent",
        _ => "error",
    };

    [Fact]
    public void Default_profile_matches_descriptor_defaults()
    {
        var profile = ReadProfile("quantum-vulnerable");
        var descriptors = Descriptors().ToList();
        Assert.Equal(descriptors.Count, profile.Count);
        foreach (var d in descriptors)
        {
            Assert.Equal(Editorconfig(d.DefaultSeverity), profile[d.Id]);
        }
    }

    [Theory]
    [InlineData("quantum-vulnerable")]
    [InlineData("cnsa2-strict")]
    public void Profiles_are_global_below_consumer_level_and_cover_every_rule(string name)
    {
        var text = File.ReadAllText(Path.Combine(RepoRoot, "src", "PqcReady.Analyzers", "profiles", $"{name}.globalconfig"));
        Assert.Contains("is_global = true", text);
        Assert.Contains("global_level = 50", text);
        Assert.Equal(Descriptors().Select(d => d.Id).Order(), ReadProfile(name).Keys.Order());
    }

    [Fact]
    public void Strict_profile_warns_on_everything_except_inventory()
    {
        foreach (var (id, severity) in ReadProfile("cnsa2-strict"))
        {
            Assert.Equal(id == "PQC020" ? "silent" : "warning", severity);
        }
    }
}
