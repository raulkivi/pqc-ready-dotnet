using System.Globalization;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>The scan coverage as <c>metadata.properties</c>, so a consumer of the CBOM can tell a clean inventory from a partial one.</summary>
public static class CoverageProperties
{
    public const string Prefix = "pqc-ready:coverage:";

    public static IReadOnlyList<CbomProperty> From(ScanCoverage coverage) =>
    [
        Count("projectsAnalyzed", coverage.Analyzed),
        Count("projectsFailed", coverage.Failed),
        Count("projectsSkipped", coverage.Skipped),
        Count("sourceFiles", coverage.SourceFiles),
        Count("unresolvedReferences", coverage.UnresolvedReferences),
        new(Prefix + "partial", coverage.IsPartial ? "true" : "false"),
    ];

    private static CbomProperty Count(string name, int value) => new(Prefix + name, value.ToString(CultureInfo.InvariantCulture));
}
