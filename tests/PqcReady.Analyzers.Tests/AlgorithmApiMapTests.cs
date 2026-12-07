using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;
using CoreCatalog = PqcReady.Core.Catalog;

namespace PqcReady.Analyzers.Tests;

public class AlgorithmApiMapTests
{
    public static TheoryData<string> NamedAlgorithms()
    {
        var data = new TheoryData<string>();
        var names = ApiCatalog.Rows.Select(row => row.Algorithm)
            .Concat(ApiCatalog.Rows.SelectMany(row => row.Uses).Select(use => use.Algorithm))
            .OfType<string>()
            .Distinct();
        foreach (var name in names)
        {
            data.Add(name);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(NamedAlgorithms))]
    public void Row_NamesCatalogAlgorithm(string algorithm) =>
        Assert.NotNull(CoreCatalog.Find(algorithm));

    [Fact]
    public void ClassicalKeyFactories_AreQuantumVulnerable() =>
        Assert.All(
            ApiCatalog.Rows.Where(row => row.Role == ApiRole.KeyFactory && CoreCatalog.Find(row.Algorithm!)!.Classification != Classification.PqcInventory),
            row => Assert.Equal(Classification.QuantumVulnerable, Classifier.Classify(new AlgorithmUse(row.Algorithm!)).First().Classification));

    // A key-size row for an algorithm without a key-size rule could never report (the old DSA KeySize branch).
    [Fact]
    public void KeySizeRows_NameAnAlgorithmWithAKeySizeRule() =>
        Assert.All(
            ApiCatalog.Rows.Where(row => row.Role is ApiRole.KeyBits or ApiRole.KeyBytes),
            row => Assert.IsType<MinimumKeySize>(CoreCatalog.ParameterRules[row.Algorithm!]));

    [Fact]
    public void RolesThatReadAnArgument_NameTheParameter() =>
        Assert.All(
            ApiCatalog.Rows.Where(row => row.Role is ApiRole.SizedBytes
                || (row.Role is ApiRole.CurveName or ApiRole.KeyBytes && row.Access is ApiAccess.StaticMethod or ApiAccess.Constructor)),
            row => Assert.NotNull(row.Parameter));

    [Fact]
    public void RolesThatReadAName_NameTheParameter() =>
        Assert.All(
            ApiCatalog.Rows.Where(row => row.Role is ApiRole.AlgorithmNameFactory or ApiRole.HashNameWrapper or ApiRole.HashNameParameter),
            row => Assert.NotNull(row.Parameter));

    [Fact]
    public async Task EveryRowType_ResolvesInTheReferencedPackages()
    {
        var bcl = await CompilationOf(Net100);
        var packages = await CompilationOf(EdDsaPackages);

        var missing = ApiCatalog.Rows.Select(row => row.Type).Distinct()
            .Where(name => (name.StartsWith("System.", StringComparison.Ordinal) ? bcl : packages).GetTypeByMetadataName(name) is null)
            .ToList();

        Assert.Empty(missing);
    }

    private static async Task<Compilation> CompilationOf(ReferenceAssemblies references) =>
        CSharpCompilation.Create(
            "ApiCatalogTypes",
            references: await references.ResolveAsync(LanguageNames.CSharp, CancellationToken.None));
}
