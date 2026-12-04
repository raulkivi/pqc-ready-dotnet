namespace PqcReady.Core;

/// <summary>
/// A named elliptic curve. <paramref name="Name"/> is the catalog name the rules compare; <paramref name="Aliases"/> are the
/// spellings of the BCL, Windows, OpenSSL and Bouncy Castle. <paramref name="CycloneDxName"/> is the CycloneDX 1.7
/// ellipticCurves registry value. Classical strength is NIST SP 800-57 Part 1 Rev. 5 Table 2 for the field size.
/// </summary>
public sealed record CurveRow(
    string Name,
    string Oid,
    int FieldBits,
    int ClassicalSecurityBits,
    string CycloneDxName,
    IReadOnlyList<string> Aliases);
