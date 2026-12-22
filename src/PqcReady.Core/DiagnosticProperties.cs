using System.Globalization;

namespace PqcReady.Core;

/// <summary>
/// Keys for the structured data an analyzer attaches to a diagnostic, so consumers such as the tool never parse message text.
/// </summary>
public static class DiagnosticProperties
{
    public const string Algorithm = "pqc.algorithm";
    public const string Family = "pqc.family";
    public const string Primitive = "pqc.primitive";
    public const string Classification = "pqc.classification";
    public const string KeySizeBits = "pqc.keySizeBits";

    /// <summary>"default" when the key size is the API's documented default; absent when the code sets it.</summary>
    public const string KeySizeSource = "pqc.keySizeSource";
    public const string Curve = "pqc.curve";
    public const string HashOutputBits = "pqc.hashOutputBits";
    public const string ParameterSet = "pqc.parameterSet";
    public const string ProtocolVersion = "pqc.protocolVersion";
    public const string CitationDocument = "pqc.citation.document";
    public const string CitationTable = "pqc.citation.table";
    public const string CitationRow = "pqc.citation.row";
    public const string DeprecatedAfter = "pqc.deprecatedAfter";
    public const string DisallowedAfter = "pqc.disallowedAfter";

    /// <summary><see cref="UserCatalog.Source"/> when an entry of the user's own catalog gave the finding; absent for the built-in catalog.</summary>
    public const string Source = "pqc.source";

    /// <summary>
    /// Enum values are their names and numbers use the invariant culture. Unknown values are left out rather than stored as null.
    /// A plain dictionary because netstandard2.0 has no <c>ImmutableDictionary</c> without a package; Roslyn callers convert it.
    /// </summary>
    public static IReadOnlyDictionary<string, string?> From(Finding finding, AlgorithmUse use)
    {
        var row = Catalog.Find(finding.Algorithm);
        var properties = new Dictionary<string, string?>
        {
            [Algorithm] = finding.Algorithm,
            [Classification] = finding.Classification.ToString(),
            [CitationDocument] = finding.Citation.Document,
            [CitationTable] = finding.Citation.Table,
            [CitationRow] = finding.Citation.Row,
        };
        AddIfKnown(properties, Family, row?.Family);
        AddIfKnown(properties, Primitive, row?.Primitive.ToString());
        AddIfKnown(properties, KeySizeBits, Invariant(use.KeySizeBits));
        AddIfKnown(properties, KeySizeSource, use.KeySizeSource);
        AddIfKnown(properties, Curve, use.Curve);
        AddIfKnown(properties, HashOutputBits, Invariant(use.HashOutputBits));
        AddIfKnown(properties, ParameterSet, use.ParameterSet);
        AddIfKnown(properties, ProtocolVersion, use.ProtocolVersion);
        AddIfKnown(properties, DeprecatedAfter, Invariant(row?.DeprecatedAfter));
        AddIfKnown(properties, DisallowedAfter, Invariant(row?.DisallowedAfter));
        return properties;
    }

    private static string? Invariant(int? value) => value?.ToString(CultureInfo.InvariantCulture);

    private static void AddIfKnown(Dictionary<string, string?> properties, string key, string? value)
    {
        if (value is not null)
        {
            properties[key] = value;
        }
    }
}
