using PqcReady.Tool.Model;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public sealed class PluralTests
{
    [Theory]
    [InlineData(0, "0 projects")]
    [InlineData(1, "1 project")]
    [InlineData(2, "2 projects")]
    [InlineData(1000, "1000 projects")]
    public void Count_uses_the_singular_only_for_exactly_one(int count, string expected) =>
        Assert.Equal(expected, Plural.Count(count, "project"));

    [Theory]
    [InlineData(0, 0, "Coverage: 0 projects analyzed, 0 failed, 0 skipped, 0 unresolved references")]
    [InlineData(1, 1, "Coverage: 1 project analyzed, 0 failed, 0 skipped, 1 unresolved reference")]
    [InlineData(2, 2, "Coverage: 2 projects analyzed, 0 failed, 0 skipped, 2 unresolved references")]
    public void The_coverage_line_agrees_in_number(int projects, int unresolved, string expected)
    {
        var coverage = new ScanCoverage(
            Enumerable.Range(0, projects)
                .Select(i => new ProjectCoverage($"P{i}", $"P{i}.csproj", "C#", CoverageStatus.Analyzed, 1, i == 0 ? unresolved : 0, null))
                .ToList());

        Assert.Equal(expected, SummaryTables.CoverageLine(coverage));
    }
}
