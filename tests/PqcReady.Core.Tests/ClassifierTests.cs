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
    [Fact] public void X25519() => Assert.Equal(new[] { "PQC006" }, Ids(new("X25519")));
    [Fact] public void X448() => Assert.Equal(new[] { "PQC006" }, Ids(new("X448")));
    [Fact] public void Dsa() => Assert.Equal(new[] { "PQC007" }, Ids(new("DSA")));
    [Fact] public void DsaRowHasNoNistDates() => Assert.Equal((null, null), (Catalog.Find("DSA")!.DeprecatedAfter, Catalog.Find("DSA")!.DisallowedAfter));
    [Fact] public void Dh2048() => Assert.Equal(new[] { "PQC001", "PQC010" }, Ids(new("DH", KeySizeBits: 2048)));
    [Fact] public void EcdhP256() => Assert.Equal(new[] { "PQC001", "PQC012" }, Ids(new("ECDH", Curve: "P-256")));
    [Fact] public void RsaKeyTransport2048() => Assert.Equal(new[] { "PQC001", "PQC010" }, Ids(new("RSA-KeyTransport", KeySizeBits: 2048)));
    [Fact] public void Sha2_256() => Assert.Equal(new[] { "PQC011" }, Ids(new("SHA-2", HashOutputBits: 256)));
    [Fact] public void Sha2_384() => Assert.Equal(new[] { "PQC022" }, Ids(new("SHA-2", HashOutputBits: 384)));
    [Fact] public void Sha3_256() => Assert.Equal(new[] { "PQC011" }, Ids(new("SHA-3", HashOutputBits: 256)));
    [Fact] public void Sha3_384() => Assert.Equal(new[] { "PQC011" }, Ids(new("SHA-3", HashOutputBits: 384)));
    [Fact] public void Sha3_512_IsNotCnsa2() => Assert.Equal(Classification.NotCnsa2, Classifier.Classify(new AlgorithmUse("SHA-3", HashOutputBits: 512)).Single().Classification);
    [Fact] public void Sha1() => Assert.Equal(new[] { "PQC011" }, Ids(new("SHA-1", HashOutputBits: 160)));
    [Fact] public void Sha1UnknownBits() => Assert.Empty(Ids(new("SHA-1")));
    [Fact] public void Md5() => Assert.Equal(new[] { "PQC011" }, Ids(new("MD5", HashOutputBits: 128)));
    [Fact] public void Md5RowHasNoClassification() => Assert.Null(Catalog.Find("MD5")!.Classification);
    [Fact] public void Sha2_256_IsNotCnsa1() => Assert.Equal(Classification.NotCnsa1, Classifier.Classify(new AlgorithmUse("SHA-2", HashOutputBits: 256)).Single().Classification);
    [Fact] public void Aes128_IsNotCnsa1() => Assert.Equal(Classification.NotCnsa1, Classifier.Classify(new AlgorithmUse("AES", KeySizeBits: 128)).Single().Classification);
    [Fact] public void Sha1RowDisallowedAfter2030() => Assert.Equal(2030, Catalog.Find("SHA-1")!.DisallowedAfter);
    [Fact] public void Aes128() => Assert.Equal(new[] { "PQC013" }, Ids(new("AES", KeySizeBits: 128)));
    [Fact] public void Aes256() => Assert.Equal(new[] { "PQC022" }, Ids(new("AES", KeySizeBits: 256)));
    [Fact] public void MlKem512() => Assert.Equal(new[] { "PQC020", "PQC021" }, Ids(new("ML-KEM", ParameterSet: "ML-KEM-512")));
    [Fact] public void MlKem1024() => Assert.Equal(new[] { "PQC020" }, Ids(new("ML-KEM", ParameterSet: "ML-KEM-1024")));
    [Fact] public void MlDsa87() => Assert.Equal(new[] { "PQC020" }, Ids(new("ML-DSA", ParameterSet: "ML-DSA-87")));
    [Fact] public void MlDsa44() => Assert.Equal(new[] { "PQC020", "PQC021" }, Ids(new("ML-DSA", ParameterSet: "ML-DSA-44")));
    [Fact] public void SlhDsa() => Assert.Equal(new[] { "PQC020", "PQC021" }, Ids(new("SLH-DSA")));
    [Fact] public void SlhDsa_IsNotCnsa2() => Assert.Equal(Classification.NotCnsa2, Classifier.Classify(new AlgorithmUse("SLH-DSA", ParameterSet: "SLH-DSA-SHA2-128s"))[1].Classification);
    [Fact] public void Lms() => Assert.Equal(new[] { "PQC020" }, Ids(new("LMS")));
    [Fact] public void Xmss() => Assert.Equal(new[] { "PQC020" }, Ids(new("XMSS")));
    [Fact] public void Tls12() => Assert.Equal(new[] { "PQC004" }, Ids(new("TLS", ProtocolVersion: "1.2")));
    [Fact] public void Tls13() => Assert.Empty(Ids(new("TLS", ProtocolVersion: "1.3")));
    [Fact] public void Sha2_512() => Assert.Equal(new[] { "PQC022" }, Ids(new("SHA-2", HashOutputBits: 512)));
    [Fact] public void AesUnknownSize_IsNotCalledApproved() => Assert.Empty(Ids(new("AES")));
    [Fact] public void Sha2UnknownBits_IsNotCalledApproved() => Assert.Empty(Ids(new("SHA-2")));

    [Fact]
    public void ApprovedFinding_CitesTheRequirementItMeets()
    {
        var finding = Classifier.Classify(new AlgorithmUse("AES", KeySizeBits: 256)).Single();

        Assert.Equal("'AES' with 256-bit key is CNSA-approved (minimum 256 bits; inventory)", finding.Message);
        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "AES-256"), finding.Citation);
        Assert.Equal("CnsaApproved", finding.Classification.ToString());
    }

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
    public void QuantumVulnerableMessage_WithoutRowDates_NamesCnsaOnly() =>
        Assert.Equal(
            "'DSA' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)",
            Classifier.Classify(new AlgorithmUse("DSA")).Single().Message);

    [Fact]
    public void PairingRow_CitesTheJointStatementAndHasNoNistDates()
    {
        var row = Catalog.Find("pairing")!;

        Assert.Equal(
            new Citation(Sources.UsgFollowUpStatement, "Most vulnerable, mitigate immediately", "Elliptic Curve Pairing-based cryptography"),
            row.Citation);
        Assert.Equal((Classification.QuantumVulnerable, Primitive.Other, "pairing-based"), (row.Classification!.Value, row.Primitive, row.Family));
        Assert.Equal((null, null), (row.DeprecatedAfter, row.DisallowedAfter));

        var finding = Assert.Single(Classifier.Classify(new AlgorithmUse("Pairing")));
        Assert.Equal("PQC008", finding.RuleId);
        Assert.Equal(
            "'Pairing' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)",
            finding.Message);
    }

    [Theory]
    [InlineData("DH-Group-22")]
    [InlineData("DH-Group-23")]
    [InlineData("DH-Group-24")]
    public void DeprecatedDhGroupRows_CiteTheJointStatementAndHaveNoNistDates(string algorithm)
    {
        var row = Catalog.Find(algorithm)!;

        Assert.Equal(
            new Citation(Sources.UsgFollowUpStatement, "Most vulnerable, mitigate immediately", "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)"),
            row.Citation);
        Assert.Equal((Classification.QuantumVulnerable, Primitive.KeyEstablishment, "FFDH"), (row.Classification!.Value, row.Primitive, row.Family));
        Assert.Equal((null, null), (row.DeprecatedAfter, row.DisallowedAfter));

        var finding = Assert.Single(Classifier.Classify(new AlgorithmUse(algorithm)));
        Assert.Equal("PQC015", finding.RuleId);
        Assert.Equal(
            $"'{algorithm}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)",
            finding.Message);
    }

    [Theory]
    [InlineData("X25519")]
    [InlineData("X448")]
    public void X25519X448Rows_CiteTheCnsa1EcdhRowAndHaveNoNistDates(string algorithm)
    {
        var row = Catalog.Find(algorithm)!;

        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "ECDH P-384"), row.Citation);
        Assert.Equal((Classification.QuantumVulnerable, Primitive.KeyEstablishment, "ECDH"), (row.Classification!.Value, row.Primitive, row.Family));
        Assert.Equal((null, null), (row.DeprecatedAfter, row.DisallowedAfter));
        Assert.False(Catalog.ParameterRules.ContainsKey(algorithm));
        Assert.Equal(
            $"'{algorithm}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; listed in NSA PP-26-4956 action 1)",
            Classifier.Classify(new AlgorithmUse(algorithm)).Single().Message);
    }

    [Theory]
    [InlineData("SHA-1", 160, "'SHA-1' with 160-bit output is below the CNSA 1.0 interim (minimum 384 bits)")]
    [InlineData("MD5", 128, "'MD5' with 128-bit output is below the CNSA 1.0 interim (minimum 384 bits)")]
    [InlineData("SHA-2", 256, "'SHA-2' with 256-bit output is below the CNSA 1.0 interim (minimum 384 bits)")]
    [InlineData("SHA-3", 384, "'SHA-3' is not listed in CNSA 2.0 (SHA-384 and SHA-512 from FIPS 180-4 are)")]
    public void HashMessages(string algorithm, int bits, string expected) =>
        Assert.Equal(expected, Classifier.Classify(new AlgorithmUse(algorithm, HashOutputBits: bits)).Single().Message);

    [Fact]
    public void HashCitations_ComeFromCnsaTables()
    {
        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "SHA-384"), Classifier.Classify(new AlgorithmUse("SHA-1", HashOutputBits: 160)).Single().Citation);
        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "SHA-384"), Classifier.Classify(new AlgorithmUse("MD5", HashOutputBits: 128)).Single().Citation);
        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "SHA-384"), Classifier.Classify(new AlgorithmUse("SHA-2", HashOutputBits: 256)).Single().Citation);
        Assert.Equal(new Citation(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "SHA-384 / SHA-512 (FIPS 180-4)"), Classifier.Classify(new AlgorithmUse("SHA-3", HashOutputBits: 512)).Single().Citation);
        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "AES-256"), Classifier.Classify(new AlgorithmUse("AES", KeySizeBits: 128)).Single().Citation);
    }

    [Fact]
    public void AdvisoryCitations_UseTheNumberedActionHeadings()
    {
        const string Action1 = "Action 1: Inventory where cryptography is currently used";
        const string Action2 = "Action 2: Move TLS services to TLS 1.3 with approved crypto profiles";
        Assert.Equal(
            new Citation(Sources.UsgFollowUpStatement, "Most vulnerable, mitigate immediately", "DSA (Digital Signature Algorithm)"),
            Catalog.Find("DSA")!.Citation);
        Assert.Equal(new Citation(Sources.NsaCsaPp264956, Action1, "elliptic curves other than P-384 or P-521"), Classifier.Classify(new AlgorithmUse("ECDSA", Curve: "P-256"))[1].Citation);
        Assert.Equal(new Citation(Sources.NsaCsaPp264956, Action2, "TLS 1.3"), Catalog.Find("TLS")!.Citation);
        Assert.Equal(new Citation(Sources.NsaCsaPp264956, Action2, "TLS 1.3"), Classifier.Classify(new AlgorithmUse("TLS", ProtocolVersion: "1.2")).Single().Citation);
    }

    [Fact]
    public void SlhDsaCitation_IsTheFaqAnswerThatNamesIt() =>
        Assert.Equal(
            new Citation(Sources.CnsaFaq22, "Q: Can I use SLH-DSA (aka SPHINCS+) to sign software?", "not part of CNSA and is not approved for any use in NSS"),
            Classifier.Classify(new AlgorithmUse("SLH-DSA", ParameterSet: "SLH-DSA-SHAKE-256f"))[1].Citation);

    [Fact]
    public void Sha1Row_KeepsNistIr8547Footnote() =>
        Assert.Equal(new Citation(Sources.NistIr8547, "Table 8 footnote 4", "SHA-1"), Catalog.Find("SHA-1")!.Citation);

    // No allowed source lists DES, Triple DES or RC2, so they cite the CNSA 1.0 cipher requirement they fail and have no NIST dates.
    [Theory]
    [InlineData("DES")]
    [InlineData("3DES")]
    [InlineData("RC2")]
    public void LegacyBlockCiphers_AreNotCnsa1AtAnyKeySize(string algorithm)
    {
        var row = Catalog.Find(algorithm)!;
        var finding = Classifier.Classify(new AlgorithmUse(algorithm)).Single();

        Assert.Equal((null, null, null), (row.Classification, row.DeprecatedAfter, row.DisallowedAfter));
        Assert.Equal((Primitive.BlockCipher, algorithm), (row.Primitive, row.Family));
        Assert.Equal(("PQC014", Classification.NotCnsa1), (finding.RuleId, finding.Classification));
        Assert.Equal(new Citation(Sources.CnssPolicy15, "CNSA 1.0", "AES-256"), finding.Citation);
        Assert.Equal($"'{algorithm}' is not listed in CNSA 1.0 or 2.0 (AES-256 is)", finding.Message);
    }

    [Fact]
    public void AesMessage() =>
        Assert.Equal(
            "'AES' with 128-bit key is below the CNSA 1.0 interim (minimum 256 bits)",
            Classifier.Classify(new AlgorithmUse("AES", KeySizeBits: 128)).Single().Message);

    [Fact]
    public void EccMessage_NamesTheAdvisoryList() =>
        Assert.Equal(
            "'ECDSA' with curve P-256 is outside P-384 and P-521 (NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384)",
            Classifier.Classify(new AlgorithmUse("ECDSA", Curve: "P-256"))[1].Message);

    [Fact]
    public void SlhDsaMessage() =>
        Assert.Equal(
            "'SLH-DSA' is not listed in CNSA 2.0 (ML-DSA-87 is the CNSA 2.0 signature)",
            Classifier.Classify(new AlgorithmUse("SLH-DSA", ParameterSet: "SLH-DSA-SHAKE-256f"))[1].Message);

    [Fact]
    public void MlKemMessage_NotesNistDefault() =>
        Assert.Equal(
            "'ML-KEM-768' is below the CNSA 2.0 parameter set (ML-KEM-1024) (NIST IR 8547 recommends ML-KEM-768 as the general default; CNSA 2.0 requires ML-KEM-1024)",
            Classifier.Classify(new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-768"))[1].Message);

    [Fact]
    public void MlDsaMessage_HasNoNistNote() =>
        Assert.Equal(
            "'ML-DSA-65' is below the CNSA 2.0 parameter set (ML-DSA-87)",
            Classifier.Classify(new AlgorithmUse("ML-DSA", ParameterSet: "ML-DSA-65"))[1].Message);

    [Fact]
    public void DefaultKeySize_IsNamedInMessage() =>
        Assert.Equal(
            "'RSA' with 2048-bit key (type default) is below the CNSA 1.0 interim (minimum 3072 bits)",
            Classifier.Classify(new AlgorithmUse("RSA", KeySizeBits: 2048, KeySizeSource: AlgorithmUse.TypeDefault))[1].Message);

    [Fact]
    public void ParameterFindingMessages()
    {
        Assert.Equal(
            "'RSA' with 2048-bit key is below the CNSA 1.0 interim (minimum 3072 bits)",
            Classifier.Classify(new AlgorithmUse("RSA", KeySizeBits: 2048))[1].Message);
        Assert.Equal(
            "TLS 1.2 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)",
            Classifier.Classify(new AlgorithmUse("TLS", ProtocolVersion: "1.2")).Single().Message);
        Assert.Equal(
            "'ML-KEM-512' is below the CNSA 2.0 parameter set (ML-KEM-1024) (NIST IR 8547 recommends ML-KEM-768 as the general default; CNSA 2.0 requires ML-KEM-1024)",
            Classifier.Classify(new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-512"))[1].Message);
        Assert.Equal(
            "'ML-KEM' is a post-quantum algorithm (inventory)",
            Classifier.Classify(new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-1024")).Single().Message);
    }

    [Fact]
    public void NeverApproved_IsViolatedByAnyUse() =>
        Assert.True(new NeverApproved("PQC021", "x", Classification.NotCnsa2, new Citation("d", "t", "r")).IsViolatedBy(new AlgorithmUse("SLH-DSA")));
}
