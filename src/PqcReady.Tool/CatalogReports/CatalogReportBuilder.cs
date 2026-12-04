using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.CatalogReports;

public static class CatalogReportBuilder
{
    public static IReadOnlyList<string> KnownAlgorithms { get; } =
        [.. Catalog.Algorithms.Select(row => row.Algorithm)];

    /// <summary>Null when the queried algorithm is not in the catalog.</summary>
    public static CatalogReport? Build(CatalogQuery query)
    {
        var tool = new CatalogToolInfo(ToolInfo.Name, ToolInfo.Version);
        if (query.Algorithm is null)
        {
            var all = Catalog.Algorithms.Select(row => Entry(row, new AlgorithmUse(row.Algorithm))).ToList();
            return new CatalogReport(tool, query, all);
        }

        var found = Catalog.Find(query.Algorithm);
        if (found is null)
        {
            return null;
        }

        var use = new AlgorithmUse(
            found.Algorithm, query.KeySizeBits, query.Curve, query.HashOutputBits, query.ParameterSet, query.ProtocolVersion);
        return new CatalogReport(tool, query, [Entry(found, use)]);
    }

    public static CatalogEntry Entry(AlgorithmRow row, AlgorithmUse use)
    {
        ParameterRuleEntry? parameterRule = Catalog.ParameterRules.TryGetValue(row.Algorithm, out var rule)
            ? new ParameterRuleEntry(
                Messages.Requirement(rule),
                ClassificationNames.Id(rule.WhenViolated),
                CatalogLookup.Format(rule.Citation))
            : null;

        var findings = Classifier.Classify(use)
            .Select(finding => new FindingEntry(
                finding.RuleId,
                ClassificationNames.Id(finding.Classification),
                finding.Message,
                CatalogLookup.Format(finding.Citation)))
            .ToList();

        return new CatalogEntry(
            row.Algorithm,
            row.Family,
            CamelCase(row.Primitive),
            row.Classification is { } classification ? ClassificationNames.Id(classification) : null,
            CatalogLookup.Format(row.Citation),
            row.DeprecatedAfter,
            row.DisallowedAfter,
            parameterRule,
            findings);
    }

    private static string CamelCase(Primitive primitive)
    {
        var name = primitive.ToString();
        return char.ToLowerInvariant(name[0]) + name[1..];
    }
}
