using System.Reflection;
using System.Runtime.Loader;
using Microsoft.CodeAnalysis;
using PqcReady.Analyzers.Catalog;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;
using CoreCatalog = PqcReady.Core.Catalog;

namespace PqcReady.Analyzers.Tests;

/// <summary>
/// The Bouncy Castle name tables against the Bouncy Castle assembly the rule tests compile with, so the table holds the
/// library's names and not remembered ones.
/// </summary>
public class BouncyCastleNameTableTests
{
    private static IEnumerable<ApiRow> NameFactoryRows() =>
        ApiCatalog.Rows.Where(row => row.Role == ApiRole.AlgorithmNameFactory && row.Names is BouncyCastleNameTable);

    [Fact]
    public void EveryFactory_HasAStringNameParameter() =>
        Assert.All(NameFactoryRows(), row => Assert.Equal("algorithm", row.Parameter));

    [Fact]
    public void EveryUse_NamesACatalogAlgorithm() =>
        Assert.All(
            NameFactoryRows().Select(row => (BouncyCastleNameTable)row.Names!).Distinct().SelectMany(table => table.Names.SelectMany(table.Find)),
            use => Assert.NotNull(CoreCatalog.Find(use.Algorithm)));

    [Fact]
    public async Task EveryName_IsAcceptedByTheReferencedBouncyCastle()
    {
        var assembly = await LoadBouncyCastle();
        var rejected = new List<string>();
        var checkedTables = new HashSet<BouncyCastleNameTable>();
        foreach (var row in NameFactoryRows())
        {
            // InitSigner and CalculateDigest read the names of GetSigner and GetDigest; only the Get methods take the name alone.
            if (assembly.GetType(row.Type, throwOnError: true)!.GetMethod(row.Member!, [typeof(string)]) is not { } factory)
            {
                continue;
            }

            var table = (BouncyCastleNameTable)row.Names!;
            checkedTables.Add(table);
            foreach (var name in table.Names)
            {
                try
                {
                    factory.Invoke(null, [name]);
                }
                catch (TargetInvocationException)
                {
                    rejected.Add($"{row.Member}(\"{name}\")");
                }
            }
        }

        Assert.Empty(rejected);
        Assert.Equal(NameFactoryRows().Select(row => row.Names).Distinct().Count(), checkedTables.Count);
    }

    // These names give no digest; the table reports SHA-1 because that is the digest Bouncy Castle builds for them.
    [Theory]
    [InlineData("DSA")]
    [InlineData("SHA/DSA")]
    [InlineData("ECDSA")]
    [InlineData("PSSwithRSA")]
    [InlineData("RSASSA-PSS")]
    [InlineData("RSAPSS")]
    [InlineData("RAWRSASSA-PSS")]
    [InlineData("RAWRSAPSS")]
    [InlineData("NONEwithRSAPSS")]
    [InlineData("NONEwithRSASSA-PSS")]
    [InlineData("1.2.840.113549.1.1.10")]
    public async Task DigestlessSignerName_IsSha1InTheTableAndInBouncyCastle(string name)
    {
        var assembly = await LoadBouncyCastle();
        var signer = assembly.GetType("Org.BouncyCastle.Security.SignerUtilities", throwOnError: true)!
            .GetMethod("GetSigner", [typeof(string)])!
            .Invoke(null, [name]);
        var algorithmName = (string)assembly.GetType("Org.BouncyCastle.Crypto.ISigner", throwOnError: true)!
            .GetProperty("AlgorithmName")!
            .GetValue(signer)!;

        Assert.StartsWith("SHA-1with", algorithmName, StringComparison.Ordinal);
        Assert.Contains(BouncyCastleNameTable.Signers.Find(name), use => use.Algorithm == "SHA-1" && use.HashOutputBits == 160);
    }

    [Fact]
    public async Task KeyGeneratorSizes_AreTheOnesBouncyCastleGenerates()
    {
        var assembly = await LoadBouncyCastle();
        var row = NameFactoryRows().Single(r => r.Member == "GetKeyGenerator");
        var factory = assembly.GetType(row.Type, throwOnError: true)!.GetMethod(row.Member!, [typeof(string)])!;
        var aes = ((BouncyCastleNameTable)row.Names!).Names.Where(name => row.Names!.Find(name)[0].Algorithm == "AES").ToList();

        Assert.NotEmpty(aes);
        Assert.All(aes, name =>
        {
            var generator = factory.Invoke(null, [name])!;
            var key = (byte[])generator.GetType().GetMethod("GenerateKey", Type.EmptyTypes)!.Invoke(generator, null)!;
            Assert.Equal(key.Length * 8, row.Names!.Find(name)[0].KeySizeBits ?? row.DefaultKeySizeBits);
        });
    }

    private static async Task<Assembly> LoadBouncyCastle()
    {
        var references = await BouncyCastle.ResolveAsync(LanguageNames.CSharp, CancellationToken.None);
        var path = references.OfType<PortableExecutableReference>()
            .Select(reference => reference.FilePath)
            .Single(file => Path.GetFileName(file) == "BouncyCastle.Cryptography.dll");
        return new AssemblyLoadContext("BouncyCastle", isCollectible: true).LoadFromAssemblyPath(path!);
    }
}
