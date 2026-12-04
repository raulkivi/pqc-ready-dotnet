using PqcReady.Core;
using PqcReady.Tool.Cbom;

namespace PqcReady.Tool.Tests;

public class AlgorithmVocabularyTests
{
    [Theory]
    [InlineData("AES", 128, 1)]
    [InlineData("AES", 256, 5)]
    public void BlockCipher_HasNistQuantumLevel(string algorithm, int bits, int level)
    {
        var use = new AlgorithmUse(algorithm, KeySizeBits: bits);

        Assert.Equal(level, AlgorithmVocabulary.NistQuantumSecurityLevel(Catalog.Find(algorithm), use));
    }

    [Fact]
    public void Sha256_HasCollisionLevels()
    {
        var use = new AlgorithmUse("SHA-2", HashOutputBits: 256);

        Assert.Equal(2, AlgorithmVocabulary.NistQuantumSecurityLevel(Catalog.Find("SHA-2"), use));
        Assert.Equal(128, AlgorithmVocabulary.ClassicalSecurityLevel(use));
    }

    [Theory]
    [InlineData("ML-KEM", "ML-KEM-512", 128)]
    [InlineData("ML-DSA", "ML-DSA-87", 256)]
    public void PqcParameterSet_HasClassicalLevel(string algorithm, string set, int bits) =>
        Assert.Equal(bits, AlgorithmVocabulary.ClassicalSecurityLevel(new AlgorithmUse(algorithm, ParameterSet: set)));

    [Theory]
    [InlineData("brainpoolP512r1", "brainpool/brainpoolP512r1")]
    [InlineData("brainpoolP320r1", "brainpool/brainpoolP320r1")]
    [InlineData("P-256", "nist/P-256")]
    [InlineData("secp256k1", "secg/secp256k1")]
    [InlineData("unknown", null)]
    public void EllipticCurve_UsesRegistryName(string curve, string? expected) =>
        Assert.Equal(expected, AlgorithmVocabulary.EllipticCurve(curve));
}
