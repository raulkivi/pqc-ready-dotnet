namespace PqcReady.Tool.CatalogReports;

public sealed record CatalogReport(CatalogToolInfo Tool, CatalogQuery Query, IReadOnlyList<CatalogEntry> Entries);

public sealed record CatalogToolInfo(string Name, string Version);

public sealed record CatalogQuery(
    string? Algorithm,
    int? KeySizeBits,
    string? Curve,
    int? HashOutputBits,
    string? ParameterSet,
    string? ProtocolVersion);

public sealed record CatalogEntry(
    string Algorithm,
    string Family,
    string Primitive,
    string? Classification,
    string Citation,
    int? DeprecatedAfter,
    int? DisallowedAfter,
    ParameterRuleEntry? ParameterRule,
    IReadOnlyList<FindingEntry> Findings);

public sealed record ParameterRuleEntry(string Requirement, string WhenViolated, string Citation);

public sealed record FindingEntry(string RuleId, string Classification, string Message, string Citation);
