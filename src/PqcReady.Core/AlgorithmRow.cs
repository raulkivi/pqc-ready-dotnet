namespace PqcReady.Core;

// Family is the CycloneDX 1.7 algorithmFamily registry value, except "pairing-based", which the CBOM leaves out.
// Classification is null when the algorithm has no classification by itself (AES, SHA-2, TLS);
// only its parameters can violate a rule. RuleId is the rule that reports the classification, null with it.
public sealed record AlgorithmRow(
    string Algorithm,
    string Family,
    Primitive Primitive,
    Classification? Classification,
    string? RuleId,
    Citation Citation,
    int? DeprecatedAfter,
    int? DisallowedAfter);
