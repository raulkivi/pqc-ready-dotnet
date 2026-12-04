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
        Assert.Equal(expected, ExitCodes.For([found], failOn, incomplete: false));

    [Fact]
    public void Ordering_is_quantum_vulnerable_then_legacy_tls_then_cnsa1_then_cnsa2()
    {
        Assert.True(ExitCodes.Rank(Classification.QuantumVulnerable) > ExitCodes.Rank(Classification.LegacyTls));
        Assert.True(ExitCodes.Rank(Classification.LegacyTls) > ExitCodes.Rank(Classification.NotCnsa1));
        Assert.True(ExitCodes.Rank(Classification.NotCnsa1) > ExitCodes.Rank(Classification.NotCnsa2));
        Assert.True(ExitCodes.Rank(Classification.NotCnsa2) > ExitCodes.Rank(Classification.PqcInventory));
    }

    [Fact]
    public void No_findings_succeed() => Assert.Equal(ExitCodes.Success, ExitCodes.For([], FailOn.NotCnsa2, incomplete: false));

    [Fact]
    public void Load_failure_wins_over_findings_and_none() =>
        Assert.Equal(ExitCodes.IncompleteScan, ExitCodes.For([Classification.QuantumVulnerable], FailOn.None, incomplete: true));

    private static ScanCoverage Coverage(CoverageStatus status, int unresolved = 0) =>
        new([new ProjectCoverage("App", "App.csproj", "C#", status, 1, unresolved, null)]);

    [Fact]
    public void Partial_coverage_is_incomplete_only_with_fail_on_partial()
    {
        var partial = Coverage(CoverageStatus.Analyzed, unresolved: 1);
        Assert.True(ExitCodes.IsIncomplete(loadFailed: false, partial, failOnPartial: true));
        Assert.False(ExitCodes.IsIncomplete(loadFailed: false, partial, failOnPartial: false));
    }

    [Fact]
    public void Complete_coverage_is_not_incomplete_with_fail_on_partial() =>
        Assert.False(ExitCodes.IsIncomplete(loadFailed: false, Coverage(CoverageStatus.Analyzed), failOnPartial: true));

    [Fact]
    public void A_load_failure_is_incomplete_without_fail_on_partial() =>
        Assert.True(ExitCodes.IsIncomplete(loadFailed: true, ScanCoverage.Empty, failOnPartial: false));

    [Fact]
    public void Coverage_counts_and_partial_flag()
    {
        var coverage = new ScanCoverage(
        [
            new ProjectCoverage("A", "A.csproj", "C#", CoverageStatus.Analyzed, 3, 2, null),
            new ProjectCoverage("B", "B.vbproj", "Visual Basic", CoverageStatus.Skipped, 0, 0, "language not supported: Visual Basic"),
            new ProjectCoverage("C", "C.csproj", "C#", CoverageStatus.Failed, 0, 0, "boom"),
        ]);
        Assert.Equal((1, 1, 1, 3, 2), (coverage.Analyzed, coverage.Failed, coverage.Skipped, coverage.SourceFiles, coverage.UnresolvedReferences));
        Assert.True(coverage.IsPartial);
        Assert.False(ScanCoverage.Empty.IsPartial);
    }
}
