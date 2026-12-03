namespace PqcReady.Core.Tests;

public class ClassifierTests
{
    private static string[] Ids(AlgorithmUse use) => Classifier.Classify(use).Select(f => f.RuleId).ToArray();

    [Fact] public void Rsa2048() => Assert.Equal(new[] { "PQC001", "PQC010" }, Ids(new("RSA", KeySizeBits: 2048)));
    [Fact] public void Rsa3072() => Assert.Equal(new[] { "PQC001" }, Ids(new("RSA", KeySizeBits: 3072)));
    [Fact] public void RsaUnknownSize() => Assert.Equal(new[] { "PQC001" }, Ids(new("RSA")));
    [Fact] public void EcdsaP256() => Assert.Equal(new[] { "PQC001", "PQC012" }, Ids(new("ECDSA", Curve: "P-256")));
    [Fact] public void EcdsaP384() => Assert.Equal(new[] { "PQC001" }, Ids(new("ECDSA", Curve: "P-384")));
    [Fact] public void EdDsa() => Assert.Equal(new[] { "PQC003" }, Ids(new("EdDSA")));
    [Fact] public void Dsa() => Assert.Equal(new[] { "PQC001" }, Ids(new("DSA")));
    [Fact] public void Dh2048() => Assert.Equal(new[] { "PQC001", "PQC010" }, Ids(new("DH", KeySizeBits: 2048)));
    [Fact] public void EcdhP256() => Assert.Equal(new[] { "PQC001", "PQC012" }, Ids(new("ECDH", Curve: "P-256")));
    [Fact] public void RsaKeyTransport2048() => Assert.Equal(new[] { "PQC001", "PQC010" }, Ids(new("RSA-KeyTransport", KeySizeBits: 2048)));
    [Fact] public void Sha2_256() => Assert.Equal(new[] { "PQC011" }, Ids(new("SHA-2", HashOutputBits: 256)));
    [Fact] public void Sha2_384() => Assert.Empty(Ids(new("SHA-2", HashOutputBits: 384)));
    [Fact] public void Sha3_256() => Assert.Equal(new[] { "PQC011" }, Ids(new("SHA-3", HashOutputBits: 256)));
    [Fact] public void Sha1() => Assert.Empty(Ids(new("SHA-1")));
    [Fact] public void Sha1RowDisallowedAfter2030() => Assert.Equal(2030, Catalog.Find("SHA-1")!.DisallowedAfter);
    [Fact] public void Aes128() => Assert.Equal(new[] { "PQC013" }, Ids(new("AES", KeySizeBits: 128)));
    [Fact] public void Aes256() => Assert.Empty(Ids(new("AES", KeySizeBits: 256)));
    [Fact] public void MlKem512() => Assert.Equal(new[] { "PQC020", "PQC021" }, Ids(new("ML-KEM", ParameterSet: "ML-KEM-512")));
    [Fact] public void MlKem1024() => Assert.Equal(new[] { "PQC020" }, Ids(new("ML-KEM", ParameterSet: "ML-KEM-1024")));
    [Fact] public void MlDsa87() => Assert.Equal(new[] { "PQC020" }, Ids(new("ML-DSA", ParameterSet: "ML-DSA-87")));
    [Fact] public void MlDsa44() => Assert.Equal(new[] { "PQC020", "PQC021" }, Ids(new("ML-DSA", ParameterSet: "ML-DSA-44")));
    [Fact] public void SlhDsa() => Assert.Equal(new[] { "PQC020" }, Ids(new("SLH-DSA")));
    [Fact] public void Lms() => Assert.Equal(new[] { "PQC020" }, Ids(new("LMS")));
    [Fact] public void Xmss() => Assert.Equal(new[] { "PQC020" }, Ids(new("XMSS")));
    [Fact] public void Tls12() => Assert.Equal(new[] { "PQC004" }, Ids(new("TLS", ProtocolVersion: "1.2")));
    [Fact] public void Tls13() => Assert.Empty(Ids(new("TLS", ProtocolVersion: "1.3")));
    [Fact] public void Unknown() => Assert.Empty(Classifier.Classify(new AlgorithmUse("Foo")));

    [Fact]
    public void QuantumVulnerableMessage()
    {
        var finding = Classifier.Classify(new AlgorithmUse("RSA")).Single();

        Assert.Equal(
            "'RSA' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)",
            finding.Message);
        Assert.Equal(Classification.QuantumVulnerable, finding.Classification);
        Assert.Equal(Sources.NistIr8547, finding.Citation.Document);
    }

    [Fact]
    public void ParameterFindingMessages()
    {
        Assert.Equal(
            "'RSA' with 2048-bit key is below the CNSA 1.0 interim (minimum 3072 bits)",
            Classifier.Classify(new AlgorithmUse("RSA", KeySizeBits: 2048))[1].Message);
        Assert.Equal(
            "'SHA-2' with 256-bit output is not CNSA 2.0 (minimum 384 bits)",
            Classifier.Classify(new AlgorithmUse("SHA-2", HashOutputBits: 256)).Single().Message);
        Assert.Equal(
            "TLS 1.2 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)",
            Classifier.Classify(new AlgorithmUse("TLS", ProtocolVersion: "1.2")).Single().Message);
        Assert.Equal(
            "'ML-KEM-512' is below the CNSA 2.0 parameter set (ML-KEM-1024)",
            Classifier.Classify(new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-512"))[1].Message);
        Assert.Equal(
            "'ML-KEM' is a post-quantum algorithm (inventory)",
            Classifier.Classify(new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-1024")).Single().Message);
    }
}
