namespace PqcReady.Core.Tests;

public class RuleIdsTests
{
    [Theory]
    [InlineData(Classification.QuantumVulnerable, Primitive.Signature, "RSA", "PQC001")]
    [InlineData(Classification.QuantumVulnerable, Primitive.KeyEstablishment, "ECDH", "PQC001")]
    [InlineData(Classification.QuantumVulnerable, Primitive.Signature, "EdDSA", "PQC003")]
    [InlineData(Classification.LegacyTls, Primitive.Protocol, "TLS", "PQC004")]
    [InlineData(Classification.NotCnsa2, Primitive.Hash, "SHA-2", "PQC011")]
    [InlineData(Classification.NotCnsa2, Primitive.BlockCipher, "AES", "PQC013")]
    [InlineData(Classification.PqcInventory, Primitive.Kem, "ML-KEM", "PQC020")]
    [InlineData(Classification.PqcBelowCnsa2, Primitive.Kem, "ML-KEM", "PQC021")]
    public void For_MapsClassification(Classification c, Primitive p, string algorithm, string expected) =>
        Assert.Equal(expected, RuleIds.For(c, p, algorithm));

    [Fact]
    public void For_NotCnsa1_UsesRuleKind()
    {
        var citation = new Citation("d", "t", "r");

        Assert.Equal("PQC010", RuleIds.For(Classification.NotCnsa1, Primitive.Signature, "RSA", new MinimumKeySize(3072, Classification.NotCnsa1, citation)));
        Assert.Equal("PQC012", RuleIds.For(Classification.NotCnsa1, Primitive.Signature, "ECDSA", new AllowedCurves(new[] { "P-384" }, Classification.NotCnsa1, citation)));
    }

    [Fact]
    public void For_NotCnsa1_WithoutRule_Throws() =>
        Assert.Throws<ArgumentException>(() => RuleIds.For(Classification.NotCnsa1, Primitive.Signature, "RSA"));

    [Fact]
    public void For_NotCnsa2_OnOtherPrimitive_Throws() =>
        Assert.Throws<ArgumentException>(() => RuleIds.For(Classification.NotCnsa2, Primitive.Signature, "RSA"));

    [Fact]
    public void Constants_AreDefined()
    {
        Assert.Equal("PQC002", RuleIds.PQC002);
        Assert.Equal("PQC021", RuleIds.PQC021);
    }
}
