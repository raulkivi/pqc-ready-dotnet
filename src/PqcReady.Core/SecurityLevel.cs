namespace PqcReady.Core;

/// <summary>
/// Classical security strength in bits and NIST post-quantum security category (IR 8547 Table 1); null when unknown.
/// Category 0 means no category is met, as for a quantum-vulnerable algorithm or a hash below category 1.
/// </summary>
public sealed record SecurityLevel(int? ClassicalBits, int? NistQuantumCategory);

/// <summary>Levels for the uses that <paramref name="Match"/> describes: same algorithm, and every parameter it sets is equal.</summary>
public sealed record SecurityLevelRow(AlgorithmUse Match, int? ClassicalBits, int? NistQuantumCategory, Citation Citation);
