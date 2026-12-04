using System.Globalization;
using PqcReady.Tool.Reports;

namespace PqcReady.Tool.CatalogReports;

public static class CatalogTables
{
    public static Table Rows(CatalogReport report) =>
        new(
            report.Query.Algorithm is null ? "Catalog" : $"Catalog: {report.Query.Algorithm}",
            ["Algorithm", "Family", "Primitive", "Classification", "Citation", "Deprecated after", "Disallowed after", "Parameter rule"],
            report.Entries.Select(Row).ToList());

    public static Table Findings(CatalogEntry entry) =>
        new(
            "Findings",
            ["Rule", "Classification", "Message", "Citation"],
            entry.Findings.Select(f => (IReadOnlyList<string>)[f.RuleId, f.Classification, f.Message, f.Citation]).ToList());

    private static IReadOnlyList<string> Row(CatalogEntry entry) =>
    [
        entry.Algorithm,
        entry.Family,
        entry.Primitive,
        entry.Classification ?? string.Empty,
        entry.Citation,
        Year(entry.DeprecatedAfter),
        Year(entry.DisallowedAfter),
        entry.ParameterRule is { } rule ? $"{rule.Requirement} ({rule.WhenViolated})" : string.Empty,
    ];

    private static string Year(int? year) => year?.ToString(CultureInfo.InvariantCulture) ?? string.Empty;
}
