namespace PqcReady.Core.Tests;

public class RuleIdsTests
{
    [Theory]
    [InlineData("RSA", "PQC001")]
    [InlineData("ECDSA", "PQC001")]
    [InlineData("DSA", "PQC007")]
    [InlineData("Pairing", "PQC008")]
    [InlineData("DH", "PQC001")]
    [InlineData("ECDH", "PQC001")]
    [InlineData("RSA-KeyTransport", "PQC001")]
    [InlineData("EdDSA", "PQC003")]
    [InlineData("X25519", "PQC006")]
    [InlineData("X448", "PQC006")]
    [InlineData("DH-Group-22", "PQC015")]
    [InlineData("DH-Group-23", "PQC015")]
    [InlineData("DH-Group-24", "PQC015")]
    [InlineData("ML-KEM", "PQC020")]
    [InlineData("ML-DSA", "PQC020")]
    [InlineData("SLH-DSA", "PQC020")]
    [InlineData("LMS", "PQC020")]
    [InlineData("XMSS", "PQC020")]
    public void Row_NamesTheRuleOfItsClassification(string algorithm, string expected) =>
        Assert.Equal(expected, Catalog.Find(algorithm)!.RuleId);

    [Fact]
    public void Row_HasRuleIdExactlyWhenClassified() =>
        Assert.All(Catalog.Algorithms, row => Assert.Equal(row.Classification is null, row.RuleId is null));

    [Theory]
    [InlineData("RSA", "PQC010")]
    [InlineData("RSA-KeyTransport", "PQC010")]
    [InlineData("DH", "PQC010")]
    [InlineData("ECDSA", "PQC012")]
    [InlineData("ECDH", "PQC012")]
    [InlineData("SHA-1", "PQC011")]
    [InlineData("SHA-2", "PQC011")]
    [InlineData("SHA-3", "PQC011")]
    [InlineData("MD5", "PQC011")]
    [InlineData("AES", "PQC013")]
    [InlineData("3DES", "PQC014")]
    [InlineData("DES", "PQC014")]
    [InlineData("RC2", "PQC014")]
    [InlineData("ML-KEM", "PQC021")]
    [InlineData("ML-DSA", "PQC021")]
    [InlineData("SLH-DSA", "PQC021")]
    [InlineData("TLS", "PQC004")]
    public void ParameterRule_NamesItsRule(string algorithm, string expected) =>
        Assert.Equal(expected, Catalog.ParameterRules[algorithm].RuleId);

    [Fact]
    public void Constants_AreDefined()
    {
        Assert.Equal("PQC002", RuleIds.PQC002);
        Assert.Equal("PQC021", RuleIds.PQC021);
    }
}
