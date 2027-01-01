using PqcReady.Core;

namespace PqcReady.Tool.Cbom;

/// <summary>
/// Maps catalog terms to CycloneDX 1.7 enum and registry values (cryptography-defs.schema.json).
/// Curve names and security levels are Core data (<see cref="Curves"/>, <see cref="SecurityLevels"/>).
/// </summary>
public static class AlgorithmVocabulary
{
    public static string Primitive(AlgorithmRow? row) => row?.Primitive switch
    {
        Core.Primitive.Signature => "signature",
        Core.Primitive.KeyEstablishment => row.Algorithm == "RSA-KeyTransport" ? "pke" : "key-agree",
        Core.Primitive.Hash => "hash",
        Core.Primitive.BlockCipher => "block-cipher",
        Core.Primitive.Kem => "kem",
        Core.Primitive.Other => "other",
        _ => "unknown",
    };

    public static string? EllipticCurve(string? curve) => curve is null ? null : Curves.Find(curve)?.CycloneDxName;

    public static int? ClassicalSecurityLevel(AlgorithmUse use) => SecurityLevels.Of(use).ClassicalBits;

    /// <summary>
    /// 0 for a quantum-vulnerable algorithm, the NIST IR 8547 category for a known parameter, else unknown.
    /// <paramref name="row"/> is the use's catalog row; Core looks it up again, so callers may pass null.
    /// </summary>
    public static int? NistQuantumSecurityLevel(AlgorithmRow? row, AlgorithmUse use) =>
        SecurityLevels.Of(row is null ? use : use with { Algorithm = row.Algorithm }).NistQuantumCategory;
}
