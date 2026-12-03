namespace PqcReady.Core;

internal static class CatalogData
{
    private static readonly Citation Cnsa1Sha384 = new(Sources.CnssPolicy15, "CNSA 1.0", "SHA-384");

    // The P-521 allowance is the advisory's inventory list; CNSS Policy 15 CNSA 1.0 names P-384 only.
    private static readonly AllowedCurves AdvisoryCurves = new(
        new[] { "P-384", "P-521" },
        Classification.NotCnsa1,
        new(Sources.NsaCsaPp264956, "Action 1 inventory list", "elliptic curves other than P-384 or P-521"),
        "NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384");

    internal static readonly AlgorithmRow[] Algorithms =
    {
        new("RSA", "RSASSA-PKCS1", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 2", "RSA"), 2030, 2035),
        new("ECDSA", "ECDSA", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 2", "ECDSA"), 2030, 2035),
        new("EdDSA", "EdDSA", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 2", "EdDSA"), 2030, 2035),
        // IR 8547 Table 2 has no DSA row, so DSA carries no NIST dates.
        new("DSA", "DSA", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NsaCsaPp264956, "Action 1 inventory list", "DSA"), null, null),
        new("DH", "FFDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 4", "Finite Field DH and MQV"), 2030, 2035),
        new("ECDH", "ECDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 4", "Elliptic Curve DH and MQV"), 2030, 2035),
        new("RSA-KeyTransport", "RSAES-OAEP", Primitive.KeyEstablishment, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 4", "RSA [SP80056B]"), 2030, 2035),
        new("AES", "AES", Primitive.BlockCipher, null, new(Sources.NistIr8547, "Table 6", "AES"), null, null),
        new("SHA-2", "SHA-2", Primitive.Hash, null, new(Sources.NistIr8547, "Table 8", "SHA-2"), null, null),
        new("SHA-3", "SHA-3", Primitive.Hash, null, new(Sources.NistIr8547, "Table 8", "SHA-3"), null, null),
        new("SHA-1", "SHA-1", Primitive.Hash, null, new(Sources.NistIr8547, "Table 8 footnote 4", "SHA-1"), null, 2030),
        // IR 8547 Table 8 does not list MD5; the row cites the CNSA 1.0 hash requirement it fails.
        new("MD5", "MD5", Primitive.Hash, null, Cnsa1Sha384, null, null),
        new("ML-KEM", "ML-KEM", Primitive.Kem, Classification.PqcInventory, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-KEM-1024"), null, null),
        new("ML-DSA", "ML-DSA", Primitive.Signature, Classification.PqcInventory, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-DSA-87"), null, null),
        new("SLH-DSA", "SLH-DSA", Primitive.Signature, Classification.PqcInventory, new(Sources.NistIr8547, "Table 3", "SLH-DSA"), null, null),
        new("LMS", "LMS", Primitive.Signature, Classification.PqcInventory, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "LMS"), null, null),
        new("XMSS", "XMSS", Primitive.Signature, Classification.PqcInventory, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "XMSS"), null, null),
        new("TLS", "TLS", Primitive.Protocol, null, new(Sources.NsaCsaPp264956, "Immediate actions", "Action 2: TLS 1.3"), null, null),
    };

    internal static readonly Dictionary<string, ParameterRule> ParameterRules = new()
    {
        ["RSA"] = new MinimumKeySize(3072, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "RSA 3072")),
        ["RSA-KeyTransport"] = new MinimumKeySize(3072, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "RSA 3072")),
        ["DH"] = new MinimumKeySize(3072, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "DH 3072")),
        ["ECDSA"] = AdvisoryCurves,
        ["ECDH"] = AdvisoryCurves,
        ["SHA-2"] = new MinimumHash(384, Classification.NotCnsa1, Cnsa1Sha384),
        ["SHA-1"] = new MinimumHash(384, Classification.NotCnsa1, Cnsa1Sha384),
        ["MD5"] = new MinimumHash(384, Classification.NotCnsa1, Cnsa1Sha384),
        // CNSA 2.0 lists SHA-384 and SHA-512 from FIPS 180-4 (SHA-2) only, so no SHA-3 output qualifies.
        ["SHA-3"] = new NeverApproved("SHA-384 and SHA-512 from FIPS 180-4 are", Classification.NotCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "SHA-384 / SHA-512 (FIPS 180-4)")),
        ["AES"] = new MinimumKeySize(256, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "AES-256")),
        ["ML-KEM"] = new AllowedParameterSets(
            new[] { "ML-KEM-1024" },
            Classification.PqcBelowCnsa2,
            new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-KEM-1024"),
            "NIST IR 8547 recommends ML-KEM-768 as the general default; CNSA 2.0 requires ML-KEM-1024"),
        ["ML-DSA"] = new AllowedParameterSets(new[] { "ML-DSA-87" }, Classification.PqcBelowCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-DSA-87")),
        ["SLH-DSA"] = new NeverApproved("ML-DSA-87 is the CNSA 2.0 signature", Classification.NotCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-DSA-87")),
        ["TLS"] = new MinimumTlsVersion("1.3", Classification.LegacyTls, new(Sources.NsaCsaPp264956, "Immediate actions", "Action 2")),
    };
}
