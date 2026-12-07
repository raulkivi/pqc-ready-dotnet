namespace PqcReady.Core;

/// <summary>Named curves as data, shared by the analyzers, the key and certificate scanners and the CBOM.</summary>
public static class Curves
{
    // The CycloneDX registry groups curves by family; "nist/" holds the FIPS 186 prime curves.
    private const string NistRegistryPrefix = "nist/";

    // SP 800-57 Part 1 Rev. 5 Table 2 by field size f: 160-223 is 80, 224-255 is 112, 256-383 is 128, 384-511 is 192, 512+ is 256.
    // RFC 5639 brainpool OIDs end in 1.1.N; odd N is the "r1" (random) curve, even N the "t1" (twisted) one.
    private static readonly CurveRow[] Rows =
    {
        new("P-192", "1.2.840.10045.3.1.1", 192, 80, "nist/P-192", new[] { "secp192r1", "prime192v1" }),
        new("P-224", "1.3.132.0.33", 224, 112, "nist/P-224", new[] { "secp224r1" }),
        new("P-256", "1.2.840.10045.3.1.7", 256, 128, "nist/P-256", new[] { "nistP256", "secp256r1", "prime256v1", "ECDSA_P256" }),
        new("P-384", "1.3.132.0.34", 384, 192, "nist/P-384", new[] { "nistP384", "secp384r1", "ECDSA_P384" }),
        new("P-521", "1.3.132.0.35", 521, 256, "nist/P-521", new[] { "nistP521", "secp521r1", "ECDSA_P521" }),
        new("secp256k1", "1.3.132.0.10", 256, 128, "secg/secp256k1", Array.Empty<string>()),
        new("brainpoolP160r1", "1.3.36.3.3.2.8.1.1.1", 160, 80, "brainpool/brainpoolP160r1", Array.Empty<string>()),
        new("brainpoolP160t1", "1.3.36.3.3.2.8.1.1.2", 160, 80, "brainpool/brainpoolP160t1", Array.Empty<string>()),
        new("brainpoolP192r1", "1.3.36.3.3.2.8.1.1.3", 192, 80, "brainpool/brainpoolP192r1", Array.Empty<string>()),
        new("brainpoolP192t1", "1.3.36.3.3.2.8.1.1.4", 192, 80, "brainpool/brainpoolP192t1", Array.Empty<string>()),
        new("brainpoolP224r1", "1.3.36.3.3.2.8.1.1.5", 224, 112, "brainpool/brainpoolP224r1", Array.Empty<string>()),
        new("brainpoolP224t1", "1.3.36.3.3.2.8.1.1.6", 224, 112, "brainpool/brainpoolP224t1", Array.Empty<string>()),
        new("brainpoolP256r1", "1.3.36.3.3.2.8.1.1.7", 256, 128, "brainpool/brainpoolP256r1", Array.Empty<string>()),
        new("brainpoolP256t1", "1.3.36.3.3.2.8.1.1.8", 256, 128, "brainpool/brainpoolP256t1", Array.Empty<string>()),
        new("brainpoolP320r1", "1.3.36.3.3.2.8.1.1.9", 320, 128, "brainpool/brainpoolP320r1", Array.Empty<string>()),
        new("brainpoolP320t1", "1.3.36.3.3.2.8.1.1.10", 320, 128, "brainpool/brainpoolP320t1", Array.Empty<string>()),
        new("brainpoolP384r1", "1.3.36.3.3.2.8.1.1.11", 384, 192, "brainpool/brainpoolP384r1", Array.Empty<string>()),
        new("brainpoolP384t1", "1.3.36.3.3.2.8.1.1.12", 384, 192, "brainpool/brainpoolP384t1", Array.Empty<string>()),
        new("brainpoolP512r1", "1.3.36.3.3.2.8.1.1.13", 512, 256, "brainpool/brainpoolP512r1", Array.Empty<string>()),
        new("brainpoolP512t1", "1.3.36.3.3.2.8.1.1.14", 512, 256, "brainpool/brainpoolP512t1", Array.Empty<string>()),
    };

    private static readonly Dictionary<string, CurveRow> ByKey = Rows
        .SelectMany(row => row.Aliases.Concat(new[] { row.Name, row.Oid }).Select(key => (key, row)))
        .ToDictionary(pair => pair.key, pair => pair.row, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyList<CurveRow> All { get; } = Rows;

    /// <summary>
    /// The NIST prime curve with this field size, as the BCL picks it for <c>new ECDsaCng(256)</c> or <c>KeySize = 384</c>;
    /// null when no NIST curve has the size.
    /// </summary>
    public static CurveRow? NistOfFieldSize(int fieldBits) =>
        Rows.FirstOrDefault(row => row.FieldBits == fieldBits && row.CycloneDxName.StartsWith(NistRegistryPrefix, StringComparison.Ordinal));

    // Key sizes that the BCL's EC key constructors and KeySize setters accept (LegalKeySizes of ECDsa and ECDiffieHellman).
    private static readonly int[] BclKeySizes = { 256, 384, 521 };

    /// <summary>
    /// The NIST curve a BCL EC key gets from <c>new ECDsaCng(bits)</c> or <c>KeySize = bits</c>; null for a size those APIs
    /// reject. P-192 and P-224 stay in <see cref="Find"/> for named curves, OIDs and key files, but no such key is created.
    /// </summary>
    public static CurveRow? NistOfKeySize(int bits) => BclKeySizes.Contains(bits) ? NistOfFieldSize(bits) : null;

    /// <summary>The curve for a catalog name, an alias or a dotted OID; null when unknown.</summary>
    public static CurveRow? Find(string nameOrOid) => ByKey.TryGetValue(nameOrOid, out var row) ? row : null;
}
