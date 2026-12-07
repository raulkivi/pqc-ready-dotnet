using System.Text.Json;

namespace PqcReady.Core.Tests;

public class CurvesTests
{
    [Theory]
    [InlineData("P-256", "P-256")]
    [InlineData("nistP256", "P-256")]
    [InlineData("secp256r1", "P-256")]
    [InlineData("prime256v1", "P-256")]
    [InlineData("ECDSA_P256", "P-256")]
    [InlineData("1.2.840.10045.3.1.7", "P-256")]
    [InlineData("nistP384", "P-384")]
    [InlineData("1.3.132.0.34", "P-384")]
    [InlineData("secp521r1", "P-521")]
    [InlineData("1.3.132.0.35", "P-521")]
    [InlineData("secP256k1", "secp256k1")]
    [InlineData("1.3.132.0.10", "secp256k1")]
    [InlineData("1.3.36.3.3.2.8.1.1.1", "brainpoolP160r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.3", "brainpoolP192r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.5", "brainpoolP224r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.7", "brainpoolP256r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.9", "brainpoolP320r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.11", "brainpoolP384r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.13", "brainpoolP512r1")]
    [InlineData("1.3.36.3.3.2.8.1.1.8", "brainpoolP256t1")]
    [InlineData("BRAINPOOLP512R1", "brainpoolP512r1")]
    public void Find_MapsNamesAndOidsToCatalogName(string nameOrOid, string expected) =>
        Assert.Equal(expected, Curves.Find(nameOrOid)?.Name);

    [Theory]
    [InlineData("unknownCurve")]
    [InlineData("1.2.3.4")]
    [InlineData("")]
    public void Find_Unknown_ReturnsNull(string nameOrOid) => Assert.Null(Curves.Find(nameOrOid));

    [Theory]
    [InlineData("P-192", 80)]
    [InlineData("P-224", 112)]
    [InlineData("P-256", 128)]
    [InlineData("P-384", 192)]
    [InlineData("P-521", 256)]
    [InlineData("secp256k1", 128)]
    [InlineData("brainpoolP160r1", 80)]
    [InlineData("brainpoolP320r1", 128)]
    [InlineData("brainpoolP512r1", 256)]
    public void ClassicalSecurity_FollowsFieldSize(string curve, int bits) =>
        Assert.Equal(bits, Curves.Find(curve)!.ClassicalSecurityBits);

    [Theory]
    [InlineData(256, "P-256")]
    [InlineData(384, "P-384")]
    [InlineData(521, "P-521")]
    public void NistOfFieldSize_PicksTheNistCurve(int fieldBits, string expected) =>
        Assert.Equal(expected, Curves.NistOfFieldSize(fieldBits)?.Name);

    [Theory]
    [InlineData(320)]
    [InlineData(512)]
    [InlineData(0)]
    [InlineData(-256)]
    [InlineData(int.MaxValue)]
    public void NistOfFieldSize_OtherSize_ReturnsNull(int fieldBits) => Assert.Null(Curves.NistOfFieldSize(fieldBits));

    [Theory]
    [InlineData(256, "P-256")]
    [InlineData(384, "P-384")]
    [InlineData(521, "P-521")]
    public void NistOfKeySize_LegalSize_PicksTheNistCurve(int bits, string expected) =>
        Assert.Equal(expected, Curves.NistOfKeySize(bits)?.Name);

    // The BCL constructors and KeySize setters never create a P-192 or P-224 key, although the curves exist.
    [Theory]
    [InlineData(192)]
    [InlineData(224)]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1000)]
    [InlineData(int.MaxValue)]
    public void NistOfKeySize_OtherSize_ReturnsNull(int bits) => Assert.Null(Curves.NistOfKeySize(bits));

    [Fact]
    public void EveryCurve_HasOidAndCycloneDxRegistryName()
    {
        var registry = LoadRegistry();

        Assert.All(Curves.All, curve =>
        {
            Assert.StartsWith("1.", curve.Oid, StringComparison.Ordinal);
            Assert.Contains(curve.CycloneDxName, registry);
            Assert.InRange(curve.FieldBits, 160, 521);
        });
    }

    [Fact]
    public void NamesAndOids_AreUnique()
    {
        var keys = Curves.All.SelectMany(c => c.Aliases.Append(c.Name).Append(c.Oid)).ToList();

        Assert.Equal(keys.Count, keys.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    private static HashSet<string> LoadRegistry()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "schema", "cryptography-defs.schema.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        return doc.RootElement.GetProperty("definitions").GetProperty("ellipticCurvesEnum").GetProperty("enum")
            .EnumerateArray().Select(e => e.GetString()!).ToHashSet();
    }
}
