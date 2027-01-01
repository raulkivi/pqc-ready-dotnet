namespace PqcReady.Core.Tests;

public sealed class MessagesRequirementTests
{
    private const string AnyRule = "PQC000";
    private static readonly Citation Any = new("doc", "table", "row");

    [Fact] public void MinimumKeySize() =>
        Assert.Equal("minimum 3072 bits", Messages.Requirement(new MinimumKeySize(AnyRule, 3072, Classification.NotCnsa1, Any)));

    [Fact] public void MinimumHash() =>
        Assert.Equal("minimum 384 bits", Messages.Requirement(new MinimumHash(AnyRule, 384, Classification.NotCnsa1, Any)));

    [Fact] public void AllowedCurves() =>
        Assert.Equal("one of P-384, P-521", Messages.Requirement(new AllowedCurves(AnyRule, ["P-384", "P-521"], Classification.NotCnsa1, Any)));

    [Fact] public void AllowedParameterSets() =>
        Assert.Equal("one of ML-KEM-1024", Messages.Requirement(new AllowedParameterSets(AnyRule, ["ML-KEM-1024"], Classification.PqcBelowCnsa2, Any)));

    [Fact] public void MinimumTlsVersion() =>
        Assert.Equal("minimum TLS 1.3", Messages.Requirement(new MinimumTlsVersion(AnyRule, "1.3", Classification.LegacyTls, Any)));

    [Fact] public void NeverApproved() =>
        Assert.Equal("not listed (ML-DSA-87 is the CNSA 2.0 signature)",
            Messages.Requirement(new NeverApproved(AnyRule, "ML-DSA-87 is the CNSA 2.0 signature", Classification.NotCnsa2, Any)));

    [Fact] public void CertificateMessage_TakesDatesFromRow() =>
        Assert.Equal(
            "Certificate request uses a quantum-vulnerable key (RSA; CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)",
            Messages.QuantumVulnerableCertificate(Catalog.Find("RSA")!));

    [Fact] public void CertificateMessage_WithoutRowDates_QuotesNoNistDates() =>
        Assert.Equal(
            "Certificate request uses a quantum-vulnerable key (DSA; CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)",
            Messages.QuantumVulnerableCertificate(Catalog.Find("DSA")!));

    [Fact] public void TlsMessage_TakesDeadlineFromRuleNote() =>
        Assert.Equal(
            "TLS 1.1 is below TLS 1.3 (some deadline)",
            Messages.ForViolation(
                new AlgorithmUse("TLS", ProtocolVersion: "1.1"),
                new MinimumTlsVersion(AnyRule, "1.3", Classification.LegacyTls, Any, "some deadline")));
}
