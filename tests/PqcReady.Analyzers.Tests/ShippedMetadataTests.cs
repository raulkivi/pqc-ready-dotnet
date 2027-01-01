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

    // A rule may have a second descriptor for its compilation-end findings; its metadata must be the same.
    private static IEnumerable<DiagnosticDescriptor> Descriptors() =>
        AllDescriptors().GroupBy(d => d.Id).Select(rule => rule.First());

    private static IEnumerable<DiagnosticDescriptor> AllDescriptors() =>
        typeof(DiagnosticIds).Assembly.GetTypes()
            .Where(t => !t.IsAbstract && typeof(DiagnosticAnalyzer).IsAssignableFrom(t))
            .SelectMany(t => ((DiagnosticAnalyzer)Activator.CreateInstance(t)!).SupportedDiagnostics);

    [Fact]
    public void Every_descriptor_links_to_its_own_existing_rule_page()
    {
        var descriptors = Descriptors().ToList();
        Assert.Equal(18, descriptors.Count);
        foreach (var d in descriptors)
        {
            Assert.Equal($"https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/{d.Id}.md", d.HelpLinkUri);
            Assert.True(File.Exists(Path.Combine(RepoRoot, "docs", "rules", $"{d.Id}.md")), d.Id);
        }
    }

    [Fact]
    public void Descriptors_of_one_rule_differ_only_in_tags()
    {
        foreach (var rule in AllDescriptors().GroupBy(d => d.Id))
        {
            Assert.Single(rule.Select(d => (d.Title, d.MessageFormat, d.Category, d.DefaultSeverity, d.IsEnabledByDefault, d.HelpLinkUri)).Distinct());
        }
    }

    // The catalog classifies AES below 256 and hashes below SHA-384 as not CNSA 1.0, so category-level severity must reach them.
    [Theory]
    [InlineData("PQC010")]
    [InlineData("PQC011")]
    [InlineData("PQC012")]
    [InlineData("PQC013")]
    [InlineData("PQC014")]
    public void Cnsa1_parameter_rules_use_the_NotCnsa1_category(string id) =>
        Assert.Equal("PqcReady.NotCnsa1", Descriptors().Single(d => d.Id == id).Category);

    [Fact]
    public void Rule_index_lists_every_rule_under_its_descriptor_category()
    {
        var listed = File.ReadAllLines(Path.Combine(RepoRoot, "docs", "rules", "README.md"))
            .Where(l => l.StartsWith("- `PqcReady.", StringComparison.Ordinal))
            .SelectMany(l => System.Text.RegularExpressions.Regex.Matches(l.Split(':', 2)[1].Split('.')[0], @"PQC\d{3}")
                .Select(m => (Id: m.Value, Category: l.Split('`')[1])))
            .OrderBy(p => p.Id)
            .ToList();

        Assert.Equal(Descriptors().Select(d => (d.Id, d.Category)).OrderBy(p => p.Id), listed);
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
    public void Strict_profile_warns_on_everything_except_inventory_and_errors_on_immediate_mitigation()
    {
        foreach (var (id, severity) in ReadProfile("cnsa2-strict"))
        {
            var expected = id switch { "PQC007" or "PQC008" or "PQC015" => "error", "PQC020" or "PQC022" => "silent", _ => "warning" };
            Assert.Equal(expected, severity);
        }
    }
}
