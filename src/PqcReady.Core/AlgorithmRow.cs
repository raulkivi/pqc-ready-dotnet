namespace PqcReady.Core;

// Family is the CycloneDX 1.7 algorithmFamily registry value.
// Classification is null when the algorithm has no classification by itself (AES, SHA-2, TLS);
// only its parameters can violate a rule.
public sealed record AlgorithmRow(
    string Algorithm,
    string Family,
    Primitive Primitive,
    Classification? Classification,
    Citation Citation,
    int? DeprecatedAfter,
    int? DisallowedAfter);
