using PqcReady.Analyzers.Catalog;
using PqcReady.Core;
using CoreCatalog = PqcReady.Core.Catalog;

namespace PqcReady.Analyzers.Tests;

public class AlgorithmApiMapTests
{
    public static TheoryData<string> MappedAlgorithms()
    {
        var data = new TheoryData<string>();
        foreach (var algorithm in AlgorithmApiMap.QuantumVulnerable.Concat(AlgorithmApiMap.EdDsa).Select(e => e.Algorithm).Distinct())
        {
            data.Add(algorithm);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(MappedAlgorithms))]
    public void MappedApi_NamesCatalogAlgorithm(string algorithm) =>
        Assert.NotNull(CoreCatalog.Find(algorithm));

    [Theory]
    [MemberData(nameof(MappedAlgorithms))]
    public void MappedApi_IsClassifiedQuantumVulnerable(string algorithm) =>
        Assert.Equal(
            Classification.QuantumVulnerable,
            Classifier.Classify(new AlgorithmUse(algorithm)).First().Classification);
}
