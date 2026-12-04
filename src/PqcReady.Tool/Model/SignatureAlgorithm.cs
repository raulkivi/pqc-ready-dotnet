using PqcReady.Core;

namespace PqcReady.Tool.Model;

/// <summary>A certificate signature algorithm. <see cref="Family"/> overrides the catalog family (RSASSA-PSS).</summary>
public sealed record SignatureAlgorithm(string Name, AlgorithmUse Use, string? Family = null)
{
    /// <summary>
    /// The digest as a catalog use, or null when the OID does not fix it (RSASSA-PSS carries it in parameters; EdDSA and ML-DSA have none).
    /// Every OID with a digest size names SHA-1 (160 bits) or a SHA-2 member, so the size decides the family.
    /// </summary>
    public AlgorithmUse? HashUse => Use.HashOutputBits is { } bits ? new(bits == 160 ? "SHA-1" : "SHA-2", HashOutputBits: bits) : null;
}
