using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class ExitCodesTests
{
    [Theory]
    [InlineData(Classification.QuantumVulnerable, FailOn.QuantumVulnerable, 1)]
    [InlineData(Classification.LegacyTls, FailOn.QuantumVulnerable, 0)]
    [InlineData(Classification.LegacyTls, FailOn.LegacyTls, 1)]
    [InlineData(Classification.QuantumVulnerable, FailOn.LegacyTls, 1)]
    [InlineData(Classification.NotCnsa1, FailOn.LegacyTls, 0)]
    [InlineData(Classification.NotCnsa1, FailOn.NotCnsa1, 1)]
    [InlineData(Classification.NotCnsa2, FailOn.NotCnsa1, 0)]
    [InlineData(Classification.NotCnsa2, FailOn.NotCnsa2, 1)]
    [InlineData(Classification.PqcBelowCnsa2, FailOn.NotCnsa2, 1)]
    [InlineData(Classification.PqcInventory, FailOn.NotCnsa2, 0)]
    [InlineData(Classification.QuantumVulnerable, FailOn.None, 0)]
    public void Fails_at_or_above_the_threshold(Classification found, FailOn failOn, int expected) =>
        Assert.Equal(expected, ExitCodes.For([found], failOn, loadFailed: false));

    [Fact]
    public void Ordering_is_quantum_vulnerable_then_legacy_tls_then_cnsa1_then_cnsa2()
    {
        Assert.True(ExitCodes.Rank(Classification.QuantumVulnerable) > ExitCodes.Rank(Classification.LegacyTls));
        Assert.True(ExitCodes.Rank(Classification.LegacyTls) > ExitCodes.Rank(Classification.NotCnsa1));
        Assert.True(ExitCodes.Rank(Classification.NotCnsa1) > ExitCodes.Rank(Classification.NotCnsa2));
        Assert.True(ExitCodes.Rank(Classification.NotCnsa2) > ExitCodes.Rank(Classification.PqcInventory));
    }

    [Fact]
    public void No_findings_succeed() => Assert.Equal(ExitCodes.Success, ExitCodes.For([], FailOn.NotCnsa2, loadFailed: false));

    [Fact]
    public void Load_failure_wins_over_findings_and_none() =>
        Assert.Equal(ExitCodes.ProjectLoadFailed, ExitCodes.For([Classification.QuantumVulnerable], FailOn.None, loadFailed: true));
}
