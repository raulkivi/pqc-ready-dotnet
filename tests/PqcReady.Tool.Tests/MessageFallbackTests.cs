using PqcReady.Core;
using PqcReady.Tool.Analysis;

namespace PqcReady.Tool.Tests;

public class MessageFallbackTests
{
    [Fact]
    public void Reads_the_leading_quoted_algorithm_and_maps_the_rule_to_its_classification()
    {
        var (finding, use) = MessageFallback.Parse(RuleIds.PQC001, Messages.QuantumVulnerable("RSA"))!.Value;

        Assert.Equal(new AlgorithmUse("RSA"), use);
        Assert.Equal(Classification.QuantumVulnerable, finding.Classification);
        Assert.Equal(RuleIds.PQC001, finding.RuleId);
        Assert.Equal(Catalog.Find("RSA")!.Citation, finding.Citation);
    }

    [Fact]
    public void Splits_a_quoted_parameter_set_into_algorithm_and_set()
    {
        var (finding, use) = MessageFallback.Parse(RuleIds.PQC021, "'ML-KEM-512' is below the CNSA 2.0 parameter set (ML-KEM-1024)")!.Value;

        Assert.Equal(new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-512"), use);
        Assert.Equal(Classification.PqcBelowCnsa2, finding.Classification);
        Assert.Equal(Catalog.ParameterRules["ML-KEM"].Citation, finding.Citation);
    }

    [Fact]
    public void Reads_the_key_algorithm_of_a_certificate_request()
    {
        var message = string.Format(Messages.QuantumVulnerableCertificateFormat, "ECDSA");
        var (_, use) = MessageFallback.Parse(RuleIds.PQC002, message)!.Value;

        Assert.Equal(new AlgorithmUse("ECDSA"), use);
    }

    [Theory]
    [InlineData("TLS 1.2 is below TLS 1.3 (NSA action 2)", "1.2")]
    [InlineData("SSL 3.0 is below TLS 1.3 (NSA action 2)", "SSL 3.0")]
    public void Reads_the_protocol_version_of_a_legacy_tls_finding(string message, string version)
    {
        var (finding, use) = MessageFallback.Parse(RuleIds.PQC004, message)!.Value;

        Assert.Equal(new AlgorithmUse("TLS", ProtocolVersion: version), use);
        Assert.Equal(Classification.LegacyTls, finding.Classification);
    }

    [Theory]
    [InlineData(RuleIds.PQC010, "'RSA' with 2048-bit key is below the CNSA 1.0 interim", Classification.NotCnsa1)]
    [InlineData(RuleIds.PQC011, "'SHA-2' with 256-bit output is not CNSA 2.0", Classification.NotCnsa2)]
    [InlineData(RuleIds.PQC012, "'ECDSA' with curve P-256 is below the CNSA 1.0 interim", Classification.NotCnsa1)]
    [InlineData(RuleIds.PQC013, "'AES' with 128-bit key is not CNSA 2.0", Classification.NotCnsa2)]
    [InlineData(RuleIds.PQC020, "'ML-DSA' is a post-quantum algorithm (inventory)", Classification.PqcInventory)]
    [InlineData(RuleIds.PQC003, "'EdDSA' is quantum-vulnerable", Classification.QuantumVulnerable)]
    public void Maps_every_rule_to_its_classification(string ruleId, string message, Classification expected) =>
        Assert.Equal(expected, MessageFallback.Parse(ruleId, message)!.Value.Finding.Classification);

    [Fact]
    public void Returns_null_for_unknown_rules_and_text_without_an_algorithm()
    {
        Assert.Null(MessageFallback.Parse("PQC999", "'RSA' is quantum-vulnerable"));
        Assert.Null(MessageFallback.Parse(RuleIds.PQC001, "no algorithm here"));
    }
}
