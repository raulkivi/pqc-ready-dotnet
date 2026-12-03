using System.Text.Json;

namespace PqcReady.Core.Tests;

public class CatalogRowTests
{
    private static readonly HashSet<string> Families = LoadFamilies();

    private static readonly string[] SourceNames =
    {
        Sources.NistIr8547,
        Sources.NsaCsaPp264956,
        Sources.CnsaFaq22,
        Sources.CnssPolicy15,
    };

    public static TheoryData<string> AlgorithmNames()
    {
        var data = new TheoryData<string>();
        foreach (var row in Catalog.Algorithms)
        {
            data.Add(row.Algorithm);
        }

        return data;
    }

    public static TheoryData<string> RuleKeys()
    {
        var data = new TheoryData<string>();
        foreach (var key in Catalog.ParameterRules.Keys)
        {
            data.Add(key);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(AlgorithmNames))]
    public void Row_IsComplete(string name)
    {
        var row = Catalog.Find(name)!;

        Assert.NotNull(row);
        Assert.False(string.IsNullOrWhiteSpace(row.Algorithm));
        Assert.Contains(row.Citation.Document, SourceNames);
        Assert.False(string.IsNullOrWhiteSpace(row.Citation.Table));
        Assert.False(string.IsNullOrWhiteSpace(row.Citation.Row));
    }

    [Theory]
    [MemberData(nameof(AlgorithmNames))]
    public void Row_FamilyIsInCycloneDxRegistry(string name)
    {
        var row = Catalog.Find(name)!;

        // TLS is a protocol, not a registry algorithm family; CBOM writes it as a protocol component.
        if (row.Primitive == Primitive.Protocol)
        {
            return;
        }

        Assert.Contains(row.Family, Families);
    }

    [Theory]
    [MemberData(nameof(AlgorithmNames))]
    public void QuantumVulnerableRow_HasNistDates(string name)
    {
        var row = Catalog.Find(name)!;

        if (row.Classification == Classification.QuantumVulnerable)
        {
            Assert.Equal(2030, row.DeprecatedAfter);
            Assert.Equal(2035, row.DisallowedAfter);
        }
    }

    [Fact]
    public void AlgorithmNames_AreUnique() =>
        Assert.Equal(Catalog.Algorithms.Count, Catalog.Algorithms.Select(r => r.Algorithm).Distinct().Count());

    [Theory]
    [MemberData(nameof(RuleKeys))]
    public void ParameterRule_NamesCatalogAlgorithmAndCitesSource(string key)
    {
        var rule = Catalog.ParameterRules[key];

        Assert.NotNull(Catalog.Find(key));
        Assert.Contains(rule.Citation.Document, SourceNames);
        Assert.False(string.IsNullOrWhiteSpace(rule.Citation.Table));
        Assert.False(string.IsNullOrWhiteSpace(rule.Citation.Row));
    }

    [Fact]
    public void Find_UnknownAlgorithm_ReturnsNull() => Assert.Null(Catalog.Find("Foo"));

    private static HashSet<string> LoadFamilies()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "schema", "cryptography-defs.schema.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        return doc.RootElement.GetProperty("definitions").GetProperty("algorithmFamiliesEnum").GetProperty("enum")
            .EnumerateArray().Select(e => e.GetString()!).ToHashSet();
    }
}
