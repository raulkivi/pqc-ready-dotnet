namespace PqcReady.Core.Tests;

public class WcfAlgorithmSuitesTests
{
    // Read from the DefaultDigest, DefaultEncryption and DefaultAsymmetricKeyWrap overrides in the .NET Framework reference source.
    [Theory]
    [InlineData("Default", "RSA-KeyTransport", 160, 256)]
    [InlineData("Basic128", "RSA-KeyTransport", 160, 128)]
    [InlineData("Basic128Rsa15", "RSA", 160, 128)]
    [InlineData("Basic128Sha256", "RSA-KeyTransport", 256, 128)]
    [InlineData("Basic128Sha256Rsa15", "RSA", 256, 128)]
    [InlineData("Basic192", "RSA-KeyTransport", 160, 192)]
    [InlineData("Basic192Rsa15", "RSA", 160, 192)]
    [InlineData("Basic192Sha256", "RSA-KeyTransport", 256, 192)]
    [InlineData("Basic192Sha256Rsa15", "RSA", 256, 192)]
    [InlineData("Basic256", "RSA-KeyTransport", 160, 256)]
    [InlineData("Basic256Rsa15", "RSA", 160, 256)]
    [InlineData("Basic256Sha256", "RSA-KeyTransport", 256, 256)]
    [InlineData("Basic256Sha256Rsa15", "RSA", 256, 256)]
    [InlineData("TripleDes", "RSA-KeyTransport", 160, null)]
    [InlineData("TripleDesRsa15", "RSA", 160, null)]
    [InlineData("TripleDesSha256", "RSA-KeyTransport", 256, null)]
    [InlineData("TripleDesSha256Rsa15", "RSA", 256, null)]
    public void Find_GivesKeyTransportDigestAndCipher(string name, string keyTransport, int digestBits, int? aesBits) =>
        Assert.Equal(
            [
                new AlgorithmUse(keyTransport),
                new AlgorithmUse(digestBits == 160 ? "SHA-1" : "SHA-2", HashOutputBits: digestBits),
                aesBits is null ? new AlgorithmUse("3DES") : new AlgorithmUse("AES", KeySizeBits: aesBits),
            ],
            WcfAlgorithmSuites.Find(name)?.Uses ?? []);

    [Fact]
    public void Find_UnknownName_IsNull() => Assert.Null(WcfAlgorithmSuites.Find("Custom"));

    [Fact]
    public void EveryUse_NamesACatalogAlgorithm() =>
        Assert.All(WcfAlgorithmSuites.All.SelectMany(suite => suite.Uses), use => Assert.NotNull(Catalog.Find(use.Algorithm)));
}
