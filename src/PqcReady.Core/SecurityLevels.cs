namespace PqcReady.Core;

/// <summary>Security levels per algorithm and parameter, as data. Curve strengths live in <see cref="Curves"/>.</summary>
public static class SecurityLevels
{
    private static SecurityLevelRow Aes(int bits, int category) =>
        new(new AlgorithmUse("AES", KeySizeBits: bits), bits, category, new(Sources.NistIr8547, "Table 6", $"AES-{bits}"));

    // Table 8 collision columns: the hash strength that signatures and certificates depend on.
    private static SecurityLevelRow Hash(string algorithm, string variant, int outputBits, int? classical, int category) =>
        new(new AlgorithmUse(algorithm, HashOutputBits: outputBits), classical, category, new(Sources.NistIr8547, "Table 8", variant));

    private static SecurityLevelRow Set(string algorithm, string set, string table, int classical, int category) =>
        new(new AlgorithmUse(algorithm, ParameterSet: set), classical, category, new(Sources.NistIr8547, table, set));

    // Classical strength only: the quantum category of these algorithms is 0 by their quantum-vulnerable classification.
    private static SecurityLevelRow Modulus(string algorithm, int bits, int classical) =>
        new(new AlgorithmUse(algorithm, KeySizeBits: bits), classical, null, new(Sources.Sp80057Part1, "Table 2", $"IFC k / FFC L = {bits}"));

    // A named group fixes its modulus, so the use states no key size.
    private static SecurityLevelRow Group(string algorithm) => Modulus(algorithm, 2048, 112) with { Match = new AlgorithmUse(algorithm) };

    private static readonly SecurityLevelRow[] Data =
    {
        Aes(128, 1),
        Aes(192, 3),
        Aes(256, 5),

        // SHA-1 collision strength is "<80 bits", so its classical level stays unknown; "< 1" is category 0.
        Hash("SHA-1", "SHA-1", 160, null, 0),
        Hash("SHA-2", "SHA-224", 224, 112, 0),
        Hash("SHA-2", "SHA-256", 256, 128, 2),
        Hash("SHA-2", "SHA-384", 384, 192, 4),
        Hash("SHA-2", "SHA-512", 512, 256, 5),
        Hash("SHA-3", "SHA3-224", 224, 112, 0),
        Hash("SHA-3", "SHA3-256", 256, 128, 2),
        Hash("SHA-3", "SHA3-384", 384, 192, 4),
        Hash("SHA-3", "SHA3-512", 512, 256, 5),

        Set("ML-KEM", "ML-KEM-512", "Table 5", 128, 1),
        Set("ML-KEM", "ML-KEM-768", "Table 5", 192, 3),
        Set("ML-KEM", "ML-KEM-1024", "Table 5", 256, 5),

        // ML-DSA-44 drops to category 1 with an RBG below 192 bits (Table 3 note 2); the table value is kept.
        Set("ML-DSA", "ML-DSA-44", "Table 3", 128, 2),
        Set("ML-DSA", "ML-DSA-65", "Table 3", 192, 3),
        Set("ML-DSA", "ML-DSA-87", "Table 3", 256, 5),
        Set("SLH-DSA", "SLH-DSA-SHA2-128s", "Table 3", 128, 1),
        Set("SLH-DSA", "SLH-DSA-SHA2-128f", "Table 3", 128, 1),
        Set("SLH-DSA", "SLH-DSA-SHAKE-128s", "Table 3", 128, 1),
        Set("SLH-DSA", "SLH-DSA-SHAKE-128f", "Table 3", 128, 1),
        Set("SLH-DSA", "SLH-DSA-SHA2-192s", "Table 3", 192, 3),
        Set("SLH-DSA", "SLH-DSA-SHA2-192f", "Table 3", 192, 3),
        Set("SLH-DSA", "SLH-DSA-SHAKE-192s", "Table 3", 192, 3),
        Set("SLH-DSA", "SLH-DSA-SHAKE-192f", "Table 3", 192, 3),
        Set("SLH-DSA", "SLH-DSA-SHA2-256s", "Table 3", 256, 5),
        Set("SLH-DSA", "SLH-DSA-SHA2-256f", "Table 3", 256, 5),
        Set("SLH-DSA", "SLH-DSA-SHAKE-256s", "Table 3", 256, 5),
        Set("SLH-DSA", "SLH-DSA-SHAKE-256f", "Table 3", 256, 5),

        Modulus("RSA", 2048, 112),
        Modulus("RSA", 3072, 128),
        Modulus("RSA", 7680, 192),
        Modulus("RSA", 15360, 256),
        Modulus("RSA-KeyTransport", 2048, 112),
        Modulus("RSA-KeyTransport", 3072, 128),
        Modulus("RSA-KeyTransport", 7680, 192),
        Modulus("RSA-KeyTransport", 15360, 256),
        Modulus("DH", 2048, 112),
        Modulus("DH", 3072, 128),
        Modulus("DH", 7680, 192),
        Modulus("DH", 15360, 256),
        // Group 22 (L = 1024) is below 112 bits, the lowest strength listed here, so its classical level stays unknown.
        Group("DH-Group-23"),
        Group("DH-Group-24"),
        Modulus("DSA", 2048, 112),
        Modulus("DSA", 3072, 128),
    };

    public static IReadOnlyList<SecurityLevelRow> Rows { get; } = Data;

    /// <summary>
    /// The row's levels, the curve's classical strength for an ECC use, and category 0 for a quantum-vulnerable algorithm
    /// (IR 8547 Tables 2 and 4 list them for transition because a quantum computer breaks them at every parameter).
    /// </summary>
    public static SecurityLevel Of(AlgorithmUse use)
    {
        var row = Data.FirstOrDefault(candidate => Matches(candidate.Match, use));
        var curve = use.Curve is null ? null : Curves.Find(use.Curve);
        var quantumVulnerable = Catalog.Find(use.Algorithm)?.Classification == Classification.QuantumVulnerable;
        return new SecurityLevel(
            row?.ClassicalBits ?? curve?.ClassicalSecurityBits,
            row?.NistQuantumCategory ?? (quantumVulnerable ? 0 : null));
    }

    private static bool Matches(AlgorithmUse match, AlgorithmUse use) =>
        string.Equals(match.Algorithm, use.Algorithm, StringComparison.OrdinalIgnoreCase)
        && (match.KeySizeBits is null || match.KeySizeBits == use.KeySizeBits)
        && (match.HashOutputBits is null || match.HashOutputBits == use.HashOutputBits)
        && (match.ParameterSet is null || string.Equals(match.ParameterSet, use.ParameterSet, StringComparison.OrdinalIgnoreCase))
        && (match.Curve is null || string.Equals(match.Curve, use.Curve, StringComparison.OrdinalIgnoreCase));
}
