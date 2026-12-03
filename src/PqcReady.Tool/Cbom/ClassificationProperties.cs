using System.Globalization;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>The <c>pqc:</c> properties: one rule, classification and citation triple per rule, then the catalog dates.</summary>
public static class ClassificationProperties
{
    public const string RuleId = "pqc:ruleId";
    public const string Classification = "pqc:classification";
    public const string Citation = "pqc:citation";
    public const string DeprecatedAfter = "pqc:deprecatedAfter";
    public const string DisallowedAfter = "pqc:disallowedAfter";
    public const string Status = "pqc:status";

    public static IReadOnlyList<CbomProperty>? From(IEnumerable<LocatedFinding> findings, AlgorithmRow? row, string? status = null)
    {
        var properties = new List<CbomProperty>();
        foreach (var finding in findings.Select(f => f.Finding).DistinctBy(f => f.RuleId).OrderBy(f => f.RuleId, StringComparer.Ordinal))
        {
            properties.Add(new(RuleId, finding.RuleId));
            properties.Add(new(Classification, ClassificationNames.Id(finding.Classification)));
            properties.Add(new(Citation, CatalogLookup.Format(finding.Citation)));
        }

        if (row?.DeprecatedAfter is { } deprecated)
        {
            properties.Add(new(DeprecatedAfter, deprecated.ToString(CultureInfo.InvariantCulture)));
        }

        if (row?.DisallowedAfter is { } disallowed)
        {
            properties.Add(new(DisallowedAfter, disallowed.ToString(CultureInfo.InvariantCulture)));
        }

        if (status is not null)
        {
            properties.Add(new(Status, status));
        }

        return properties.Count == 0 ? null : properties;
    }
}
