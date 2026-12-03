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
    }
}
