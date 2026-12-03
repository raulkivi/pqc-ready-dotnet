namespace PqcReady.Core;

internal static class CatalogData
{
    internal static readonly AlgorithmRow[] Algorithms =
    {
        new("RSA", "RSASSA-PKCS1", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 2", "RSA"), 2030, 2035),
        new("ECDSA", "ECDSA", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 2", "ECDSA"), 2030, 2035),
        new("EdDSA", "EdDSA", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 2", "EdDSA"), 2030, 2035),
        new("DSA", "DSA", Primitive.Signature, Classification.QuantumVulnerable, new(Sources.NsaCsaPp264956, "Action 1 inventory list", "DSA"), 2030, 2035),
        new("DH", "FFDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 4", "Finite Field DH and MQV"), 2030, 2035),
        new("ECDH", "ECDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 4", "Elliptic Curve DH and MQV"), 2030, 2035),
        new("RSA-KeyTransport", "RSAES-OAEP", Primitive.KeyEstablishment, Classification.QuantumVulnerable, new(Sources.NistIr8547, "Table 4", "RSA [SP80056B]"), 2030, 2035),
        new("AES", "AES", Primitive.BlockCipher, null, new(Sources.NistIr8547, "Table 6", "AES"), null, null),
        new("SHA-2", "SHA-2", Primitive.Hash, null, new(Sources.NistIr8547, "Table 8", "SHA-2"), null, null),
        new("SHA-3", "SHA-3", Primitive.Hash, null, new(Sources.NistIr8547, "Table 8", "SHA-3"), null, null),
        new("SHA-1", "SHA-1", Primitive.Hash, null, new(Sources.NistIr8547, "Table 8 footnote 4", "SHA-1"), null, 2030),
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
        ["ECDSA"] = new AllowedCurves(new[] { "P-384", "P-521" }, Classification.NotCnsa1, new(Sources.NsaCsaPp264956, "Action 1 inventory list", "elliptic curves other than P-384 or P-521")),
        ["ECDH"] = new AllowedCurves(new[] { "P-384", "P-521" }, Classification.NotCnsa1, new(Sources.NsaCsaPp264956, "Action 1 inventory list", "elliptic curves other than P-384 or P-521")),
        ["SHA-2"] = new MinimumHash(384, Classification.NotCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "SHA-384 / SHA-512")),
        ["SHA-3"] = new MinimumHash(384, Classification.NotCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "SHA-384 / SHA-512")),
        ["AES"] = new MinimumKeySize(256, Classification.NotCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "AES-256")),
        ["ML-KEM"] = new AllowedParameterSets(new[] { "ML-KEM-1024" }, Classification.PqcBelowCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-KEM-1024")),
        ["ML-DSA"] = new AllowedParameterSets(new[] { "ML-DSA-87" }, Classification.PqcBelowCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-DSA-87")),
        ["TLS"] = new MinimumTlsVersion("1.3", Classification.LegacyTls, new(Sources.NsaCsaPp264956, "Immediate actions", "Action 2")),
    };
}
