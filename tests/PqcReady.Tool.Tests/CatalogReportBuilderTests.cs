using PqcReady.Core;
using PqcReady.Tool.CatalogReports;

namespace PqcReady.Tool.Tests;

public class CatalogReportBuilderTests
{
    private static CatalogQuery Query(
        string? algorithm = null, int? keySize = null, string? curve = null, string? parameterSet = null, string? protocol = null) =>
        new(algorithm, keySize, curve, null, parameterSet, protocol);

    private static CatalogEntry Single(CatalogQuery query)
    {
        var report = CatalogReportBuilder.Build(query);
        Assert.NotNull(report);
        return Assert.Single(report.Entries);
    }

    private static string[] RuleIds(CatalogEntry entry) => [.. entry.Findings.Select(finding => finding.RuleId)];

    [Fact]
    public void FullListHasOneEntryPerRowInCatalogOrder()
    {
        var report = CatalogReportBuilder.Build(Query());

        Assert.NotNull(report);
        Assert.Null(report.Query.Algorithm);
        Assert.Equal(Catalog.Algorithms.Select(row => row.Algorithm), report.Entries.Select(entry => entry.Algorithm));
    }

    [Fact]
    public void RsaBelow3072ReportsClassificationAndParameterFinding()
    {
        var entry = Single(Query("RSA", keySize: 2048));

        Assert.Equal(["PQC001", "PQC010"], RuleIds(entry));
        Assert.Equal("quantum-vulnerable", entry.Classification);
        Assert.Equal(2030, entry.DeprecatedAfter);
        Assert.Equal(2035, entry.DisallowedAfter);
        Assert.Equal("minimum 3072 bits", entry.ParameterRule?.Requirement);
        Assert.Equal("not-cnsa1", entry.ParameterRule?.WhenViolated);
    }

    [Fact]
    public void Rsa3072ReportsOnlyTheClassification() =>
        Assert.Equal(["PQC001"], RuleIds(Single(Query("RSA", keySize: 3072))));

    [Fact]
    public void MlKem1024IsInventoryOnly()
    {
        var entry = Single(Query("ML-KEM", parameterSet: "ML-KEM-1024"));

        Assert.Equal(["PQC020"], RuleIds(entry));
        Assert.Equal("pqc-inventory", entry.Classification);
    }

    [Fact]
    public void MlKem768ViolatesTheParameterSetRule() =>
        Assert.Contains("PQC021", RuleIds(Single(Query("ML-KEM", parameterSet: "ML-KEM-768"))));

    [Fact]
    public void X25519IsPqc006WithoutNistDates()
    {
        var entry = Single(Query("x25519"));

        Assert.Equal(["PQC006"], RuleIds(entry));
        Assert.Equal("quantum-vulnerable", entry.Classification);
        Assert.Null(entry.DeprecatedAfter);
        Assert.Null(entry.DisallowedAfter);
        Assert.Null(entry.ParameterRule);
    }

    [Fact]
    public void DsaIsPqc007CitingTheJointStatement()
    {
        var entry = Single(Query("dsa"));

        Assert.Equal(["PQC007"], RuleIds(entry));
        Assert.Equal("quantum-vulnerable", entry.Classification);
        Assert.Null(entry.DeprecatedAfter);
        Assert.Null(entry.DisallowedAfter);
        Assert.Contains(Sources.UsgFollowUpStatement, entry.Citation, StringComparison.Ordinal);
    }

    [Fact]
    public void PairingIsPqc008CitingTheJointStatement()
    {
        var entry = Single(Query("pairing"));

        Assert.Equal(["PQC008"], RuleIds(entry));
        Assert.Equal("quantum-vulnerable", entry.Classification);
        Assert.Equal("other", entry.Primitive);
        Assert.Null(entry.DeprecatedAfter);
        Assert.Null(entry.DisallowedAfter);
        Assert.Contains(Sources.UsgFollowUpStatement, entry.Citation, StringComparison.Ordinal);
    }

    [Fact]
    public void DhGroup24IsPqc015WithoutNistDates()
    {
        var entry = Single(Query("dh-group-24"));

        Assert.Equal(["PQC015"], RuleIds(entry));
        Assert.Equal("quantum-vulnerable", entry.Classification);
        Assert.Null(entry.DeprecatedAfter);
        Assert.Null(entry.DisallowedAfter);
        Assert.Null(entry.ParameterRule);
    }

    [Fact]
    public void AlgorithmLookupIsCaseInsensitive() =>
        Assert.Contains("PQC012", RuleIds(Single(Query("ecdsa", curve: "P-256"))));

    [Fact]
    public void AesHasNoClassificationButAKeySizeRule()
    {
        var entry = Single(Query("AES"));

        Assert.Null(entry.Classification);
        Assert.Equal("minimum 256 bits", entry.ParameterRule?.Requirement);
    }

    [Fact]
    public void LegacyTlsVersionIsFlagged() =>
        Assert.Equal(["PQC004"], RuleIds(Single(Query("TLS", protocol: "1.2"))));

    [Fact]
    public void UnknownAlgorithmYieldsNull()
    {
        Assert.Null(CatalogReportBuilder.Build(Query("Foo")));
        Assert.Contains("RSA", CatalogReportBuilder.KnownAlgorithms);
        Assert.Contains("TLS", CatalogReportBuilder.KnownAlgorithms);
    }

    [Theory]
    [InlineData("RSA", "signature")]
    [InlineData("DH", "keyEstablishment")]
    [InlineData("AES", "blockCipher")]
    [InlineData("ML-KEM", "kem")]
    public void PrimitiveIsCamelCased(string algorithm, string expected) =>
        Assert.Equal(expected, Single(Query(algorithm)).Primitive);
}
