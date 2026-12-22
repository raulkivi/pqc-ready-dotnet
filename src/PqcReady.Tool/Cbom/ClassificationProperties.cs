using System.Globalization;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>
/// The <c>pqc:</c> properties: one indexed group per finding (<c>pqc:finding.1.ruleId</c>, <c>pqc:finding.1.classification</c>, …),
/// in rule order. CycloneDX properties are a flat name/value list, so the index is what ties a citation and dates to their rule.
/// </summary>
public static class ClassificationProperties
{
    public const string FindingPrefix = "pqc:finding.";
    public const string RuleId = "ruleId";
    public const string Classification = "classification";
    public const string Citation = "citation";
    public const string DeprecatedAfter = "deprecatedAfter";
    public const string DisallowedAfter = "disallowedAfter";
    public const string Source = "source";
    public const string Status = "pqc:status";

    public static string Name(int index, string key) => $"{FindingPrefix}{index.ToString(CultureInfo.InvariantCulture)}.{key}";

    public static IReadOnlyList<CbomProperty>? From(IEnumerable<LocatedFinding> findings, string? status = null)
    {
        var properties = new List<CbomProperty>();
        var index = 0;
        foreach (var group in findings.GroupBy(f => f.RuleId).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var finding = group.First().Finding;
            index++;
            properties.Add(new(Name(index, RuleId), finding.RuleId));
            properties.Add(new(Name(index, Classification), ClassificationNames.Id(finding.Classification)));
            properties.Add(new(Name(index, Citation), CatalogLookup.Format(finding.Citation)));
            AddDates(properties, index, Catalog.Find(finding.Algorithm));

            // The component lists all its occurrences, so this says that at least one of them rests on the user's own entry.
            if (group.Any(f => f.IsFromUserCatalog))
            {
                properties.Add(new(Name(index, Source), UserCatalog.Source));
            }
        }

        if (status is not null)
        {
            properties.Add(new(Status, status));
        }

        return properties.Count == 0 ? null : properties;
    }

    private static void AddDates(List<CbomProperty> properties, int index, AlgorithmRow? row)
    {
        if (row?.DeprecatedAfter is { } deprecated)
        {
            properties.Add(new(Name(index, DeprecatedAfter), deprecated.ToString(CultureInfo.InvariantCulture)));
        }

        if (row?.DisallowedAfter is { } disallowed)
        {
            properties.Add(new(Name(index, DisallowedAfter), disallowed.ToString(CultureInfo.InvariantCulture)));
        }
    }
}
