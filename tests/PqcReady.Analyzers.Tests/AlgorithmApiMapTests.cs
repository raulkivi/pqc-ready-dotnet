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
    public void ClassicalAsymmetricKeyFactories_AreQuantumVulnerable() =>
        Assert.All(
            KeyFactories(row => row.Classification != Classification.PqcInventory && row.Primitive != Primitive.BlockCipher),
            row => Assert.Equal(Classification.QuantumVulnerable, Classifier.Classify(new AlgorithmUse(row.Algorithm!)).First().Classification));

    // A factory row states no key size, so a cipher that only its key size decides (AES) could never report.
    [Fact]
    public void BlockCipherFactories_AreNotCnsa1AtAnyKeySize() =>
        Assert.All(
            KeyFactories(row => row.Primitive == Primitive.BlockCipher),
            row => Assert.Equal(Classification.NotCnsa1, Classifier.Classify(new AlgorithmUse(row.Algorithm!)).Single().Classification));

    private static IEnumerable<ApiRow> KeyFactories(Func<AlgorithmRow, bool> filter) =>
        ApiCatalog.Rows.Where(row => row.Role == ApiRole.KeyFactory && filter(CoreCatalog.Find(row.Algorithm!)!));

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
        var frameworkOnly = await CompilationOf(Net48Web);
        var frameworkXml = await CompilationOf(Net48Xml);
        var frameworkIdentity = await CompilationOf(Net48IdentityModel);
        var frameworkWcf = await CompilationOf(Net48ServiceModel);
        var identityTokens = await CompilationOf(IdentityModelTokens);
        var bouncyCastle1 = await CompilationOf(BouncyCastle1);

        // A Library row may name a namespace; PairingAnalyzerTests covers those.
        var missing = ApiCatalog.Rows.Where(row => row.Access != ApiAccess.Library).Select(row => row.Type).Distinct()
            .Where(name => CompilationFor(name).GetTypeByMetadataName(name) is null)
            .ToList();

        Assert.Empty(missing);

        Compilation CompilationFor(string name) =>
            name.StartsWith("System.Web.", StringComparison.Ordinal) || name.EndsWith(".MACTripleDES", StringComparison.Ordinal) ? frameworkOnly
            : name.StartsWith("System.Security.Cryptography.Xml.", StringComparison.Ordinal) ? frameworkXml
            : name.StartsWith("System.IdentityModel.", StringComparison.Ordinal) ? frameworkIdentity
            : name.StartsWith("System.ServiceModel.", StringComparison.Ordinal) ? frameworkWcf
            : name.StartsWith("Microsoft.IdentityModel.", StringComparison.Ordinal) ? identityTokens
            : name.StartsWith("System.", StringComparison.Ordinal) ? bcl
            : name.EndsWith(".AesFastEngine", StringComparison.Ordinal) ? bouncyCastle1
            : packages;
    }

    private static async Task<Compilation> CompilationOf(ReferenceAssemblies references) =>
        CSharpCompilation.Create(
            "ApiCatalogTypes",
            references: await references.ResolveAsync(LanguageNames.CSharp, CancellationToken.None));
}
