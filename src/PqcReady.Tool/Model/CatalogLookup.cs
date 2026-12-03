using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>Catalog facts for a finding that arrived without them.</summary>
public static class CatalogLookup
{
    private static readonly Citation Unknown = new("unknown", string.Empty, string.Empty);

    /// <summary>The row citation when the row carries the classification, else the parameter rule's.</summary>
    public static Citation CitationFor(string algorithm, Classification classification)
    {
        var row = Catalog.Find(algorithm);
        if (row is null)
        {
            return Unknown;
        }

        if (row.Classification != classification
            && Catalog.ParameterRules.TryGetValue(row.Algorithm, out var rule)
            && rule.WhenViolated == classification)
        {
            return rule.Citation;
        }

        return row.Citation;
    }

    public static string Format(Citation citation) =>
        string.Join(", ", new[] { citation.Document, citation.Table, citation.Row }.Where(part => part.Length > 0));
}
