using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class AnalyzerDiscoveryTests
{
    [Fact]
    public void Finds_the_shipped_analyzers_and_their_default_severities()
    {
        var analyzers = AnalyzerDiscovery.FromPqcReadyAnalyzers();
        var severities = AnalyzerDiscovery.DefaultSeverities(analyzers);

        Assert.NotEmpty(analyzers);
        Assert.Equal(FindingSeverity.Warning, severities[RuleIds.PQC001]);
        Assert.Equal(FindingSeverity.Warning, severities[RuleIds.PQC002]);
        Assert.Equal(FindingSeverity.Warning, severities[RuleIds.PQC004]);
        Assert.Equal(FindingSeverity.Warning, severities[RuleIds.PQC006]);
        Assert.Equal(FindingSeverity.Error, severities[RuleIds.PQC007]);
        Assert.Equal(FindingSeverity.Error, severities[RuleIds.PQC008]);
        Assert.Equal(FindingSeverity.Error, severities[RuleIds.PQC015]);
    }

    [Fact]
    public void Rule_titles_are_the_descriptor_titles()
    {
        var titles = AnalyzerDiscovery.RuleTitles(AnalyzerDiscovery.FromPqcReadyAnalyzers());

        Assert.Equal("Quantum-vulnerable asymmetric algorithm", titles[RuleIds.PQC001]);
        Assert.Equal("Certificate request uses a quantum-vulnerable key", titles[RuleIds.PQC002]);
        Assert.Equal("RSA modulus below 3072 bits", titles[RuleIds.PQC010]);
        Assert.Equal("X25519 and X448 key agreement is quantum-vulnerable and not in CNSA 1.0 or 2.0", titles[RuleIds.PQC006]);
        Assert.Equal("DSA is quantum-vulnerable and should be mitigated immediately", titles[RuleIds.PQC007]);
        Assert.Equal("Pairing-based cryptography is quantum-vulnerable and should be mitigated immediately", titles[RuleIds.PQC008]);
        Assert.Equal("Deprecated Diffie-Hellman group (RFC 5114 groups 22, 23, 24)", titles[RuleIds.PQC015]);
    }
}
