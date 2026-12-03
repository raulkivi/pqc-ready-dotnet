using PqcReady.Core;

namespace PqcReady.Tool.Cbom;

/// <summary>Maps catalog terms to CycloneDX 1.7 enum and registry values (cryptography-defs.schema.json). Data only.</summary>
public static class AlgorithmVocabulary
{
    private static readonly Dictionary<string, string> CurveRegistry = new(StringComparer.OrdinalIgnoreCase)
    {
        ["P-192"] = "nist/P-192",
        ["P-224"] = "nist/P-224",
        ["P-256"] = "nist/P-256",
        ["P-384"] = "nist/P-384",
        ["P-521"] = "nist/P-521",
        ["secp256k1"] = "secg/secp256k1",
        ["brainpoolP256r1"] = "brainpool/brainpoolP256r1",
        ["brainpoolP384r1"] = "brainpool/brainpoolP384r1",
    };

    // SP 800-57 Part 1 Table 2 strengths for the parameters the catalog rules check.
    private static readonly Dictionary<string, int> ClassicalLevels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["RSA-2048"] = 112,
        ["RSA-3072"] = 128,
        ["P-256"] = 128,
        ["P-384"] = 192,
        ["P-521"] = 256,
        ["AES-128"] = 128,
        ["AES-192"] = 192,
        ["AES-256"] = 256,
    };

    // Security categories as listed in NIST IR 8547 final, Table 3 (ML-DSA) and Table 5 (ML-KEM), from FIPS 204 and 203.
    private static readonly Dictionary<string, int> QuantumLevels = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ML-KEM-512"] = 1,
        ["ML-KEM-768"] = 3,
        ["ML-KEM-1024"] = 5,
        ["ML-DSA-44"] = 2,
        ["ML-DSA-65"] = 3,
        ["ML-DSA-87"] = 5,
    };

    public static string Primitive(AlgorithmRow? row) => row?.Primitive switch
    {
        Core.Primitive.Signature => "signature",
        Core.Primitive.KeyEstablishment => row.Algorithm == "RSA-KeyTransport" ? "pke" : "key-agree",
        Core.Primitive.Hash => "hash",
        Core.Primitive.BlockCipher => "block-cipher",
        Core.Primitive.Kem => "kem",
        _ => "unknown",
    };

    public static string? EllipticCurve(string? curve) =>
        curve is not null && CurveRegistry.TryGetValue(curve, out var value) ? value : null;

    public static int? ClassicalSecurityLevel(AlgorithmUse use) =>
        Level(ClassicalLevels, use.Curve)
        ?? Level(ClassicalLevels, use.KeySizeBits is { } bits ? $"{use.Algorithm}-{bits}" : null);

    /// <summary>0 for a quantum-vulnerable algorithm, the FIPS category for a known PQC parameter set, else unknown.</summary>
    public static int? NistQuantumSecurityLevel(AlgorithmRow? row, AlgorithmUse use) =>
        row?.Classification == Classification.QuantumVulnerable ? 0 : Level(QuantumLevels, use.ParameterSet);

    private static int? Level(Dictionary<string, int> levels, string? key) =>
        key is not null && levels.TryGetValue(key, out var level) ? level : null;
}
