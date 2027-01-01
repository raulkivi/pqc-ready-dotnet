namespace PqcReady.Core;

internal static class CatalogData
{
    private static readonly Citation Cnsa1Sha384 = new(Sources.CnssPolicy15, "CNSA 1.0", "SHA-384");

    private static readonly Citation Cnsa1Aes256 = new(Sources.CnssPolicy15, "CNSA 1.0", "AES-256");

    // No allowed source names X25519 or X448; they fail the CNSA 1.0 ECDH requirement they would have to meet.
    private static readonly Citation Cnsa1EcdhP384 = new(Sources.CnssPolicy15, "CNSA 1.0", "ECDH P-384");

    private static readonly Citation DeprecatedDhGroups = new(
        Sources.UsgFollowUpStatement,
        Sources.UsgMitigateImmediately,
        "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)");

    // The P-521 allowance is the advisory's inventory list; CNSS Policy 15 CNSA 1.0 names P-384 only.
    private static readonly AllowedCurves AdvisoryCurves = new(
        RuleIds.PQC012,
        new[] { "P-384", "P-521" },
        Classification.NotCnsa1,
        new(Sources.NsaCsaPp264956, "Action 1: Inventory where cryptography is currently used", "elliptic curves other than P-384 or P-521"),
        "NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384");

    internal static readonly AlgorithmRow[] Algorithms =
    {
        new("RSA", "RSASSA-PKCS1", Primitive.Signature, Classification.QuantumVulnerable, RuleIds.PQC001, new(Sources.NistIr8547, "Table 2", "RSA"), 2030, 2035),
        new("ECDSA", "ECDSA", Primitive.Signature, Classification.QuantumVulnerable, RuleIds.PQC001, new(Sources.NistIr8547, "Table 2", "ECDSA"), 2030, 2035),
        new("EdDSA", "EdDSA", Primitive.Signature, Classification.QuantumVulnerable, RuleIds.PQC003, new(Sources.NistIr8547, "Table 2", "EdDSA"), 2030, 2035),
        // IR 8547 Table 2 has no DSA row, so DSA carries no NIST dates.
        new("DSA", "DSA", Primitive.Signature, Classification.QuantumVulnerable, RuleIds.PQC007, new(Sources.UsgFollowUpStatement, Sources.UsgMitigateImmediately, "DSA (Digital Signature Algorithm)"), null, null),
        // A pairing library serves signatures (BLS, BBS), commitments and proofs (KZG, Groth16) and identity-based encryption, so the
        // row names no scheme, curve or primitive. IR 8547 has no pairing row, so no NIST dates.
        new("Pairing", "pairing-based", Primitive.Other, Classification.QuantumVulnerable, RuleIds.PQC008, new(Sources.UsgFollowUpStatement, Sources.UsgMitigateImmediately, "Elliptic Curve Pairing-based cryptography"), null, null),
        new("DH", "FFDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC001, new(Sources.NistIr8547, "Table 4", "Finite Field DH and MQV"), 2030, 2035),
        new("ECDH", "ECDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC001, new(Sources.NistIr8547, "Table 4", "Elliptic Curve DH and MQV"), 2030, 2035),
        // ECDH over Curve25519 and Curve448 (RFC 7748). IR 8547 Table 4 covers SP 800-56A schemes, which exclude these curves,
        // so the rows carry no NIST dates. Kept apart from ECDH so its dates and curve rule (PQC012) do not apply.
        new("X25519", "ECDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC006, Cnsa1EcdhP384, null, null),
        new("X448", "ECDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC006, Cnsa1EcdhP384, null, null),
        // The RFC 5114 groups, by IKE group number; DhGroups holds their primes. IR 8547 Table 4 names no group and covers finite-field
        // DH from 112 bits of strength, which group 22 does not reach, so the rows carry no NIST dates. Kept apart from DH so that
        // the immediate tier has its own rule.
        new("DH-Group-22", "FFDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC015, DeprecatedDhGroups, null, null),
        new("DH-Group-23", "FFDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC015, DeprecatedDhGroups, null, null),
        new("DH-Group-24", "FFDH", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC015, DeprecatedDhGroups, null, null),
        new("RSA-KeyTransport", "RSAES-OAEP", Primitive.KeyEstablishment, Classification.QuantumVulnerable, RuleIds.PQC001, new(Sources.NistIr8547, "Table 4", "RSA [SP80056B]"), 2030, 2035),
        new("AES", "AES", Primitive.BlockCipher, null, null, new(Sources.NistIr8547, "Table 6", "AES"), null, null),
        // IR 8547 Table 6 does not list DES, Triple DES or RC2; the rows cite the CNSA 1.0 cipher requirement they fail.
        new("DES", "DES", Primitive.BlockCipher, null, null, Cnsa1Aes256, null, null),
        new("3DES", "3DES", Primitive.BlockCipher, null, null, Cnsa1Aes256, null, null),
        new("RC2", "RC2", Primitive.BlockCipher, null, null, Cnsa1Aes256, null, null),
        new("SHA-2", "SHA-2", Primitive.Hash, null, null, new(Sources.NistIr8547, "Table 8", "SHA-2"), null, null),
        new("SHA-3", "SHA-3", Primitive.Hash, null, null, new(Sources.NistIr8547, "Table 8", "SHA-3"), null, null),
        new("SHA-1", "SHA-1", Primitive.Hash, null, null, new(Sources.NistIr8547, "Table 8 footnote 4", "SHA-1"), null, 2030),
        // IR 8547 Table 8 does not list MD5; the row cites the CNSA 1.0 hash requirement it fails.
        new("MD5", "MD5", Primitive.Hash, null, null, Cnsa1Sha384, null, null),
        new("ML-KEM", "ML-KEM", Primitive.Kem, Classification.PqcInventory, RuleIds.PQC020, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-KEM-1024"), null, null),
        new("ML-DSA", "ML-DSA", Primitive.Signature, Classification.PqcInventory, RuleIds.PQC020, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-DSA-87"), null, null),
        new("SLH-DSA", "SLH-DSA", Primitive.Signature, Classification.PqcInventory, RuleIds.PQC020, new(Sources.NistIr8547, "Table 3", "SLH-DSA"), null, null),
        new("LMS", "LMS", Primitive.Signature, Classification.PqcInventory, RuleIds.PQC020, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "LMS"), null, null),
        new("XMSS", "XMSS", Primitive.Signature, Classification.PqcInventory, RuleIds.PQC020, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "XMSS"), null, null),
        new("TLS", "TLS", Primitive.Protocol, null, null, new(Sources.NsaCsaPp264956, "Action 2: Move TLS services to TLS 1.3 with approved crypto profiles", "TLS 1.3"), null, null),
    };

    internal static readonly Dictionary<string, ParameterRule> ParameterRules = new()
    {
        ["RSA"] = new MinimumKeySize(RuleIds.PQC010, 3072, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "RSA 3072")),
        ["RSA-KeyTransport"] = new MinimumKeySize(RuleIds.PQC010, 3072, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "RSA 3072")),
        ["DH"] = new MinimumKeySize(RuleIds.PQC010, 3072, Classification.NotCnsa1, new(Sources.CnssPolicy15, "CNSA 1.0", "DH 3072")),
        ["ECDSA"] = AdvisoryCurves,
        ["ECDH"] = AdvisoryCurves,
        ["SHA-2"] = new MinimumHash(RuleIds.PQC011, 384, Classification.NotCnsa1, Cnsa1Sha384),
        ["SHA-1"] = new MinimumHash(RuleIds.PQC011, 384, Classification.NotCnsa1, Cnsa1Sha384),
        ["MD5"] = new MinimumHash(RuleIds.PQC011, 384, Classification.NotCnsa1, Cnsa1Sha384),
        // CNSA 2.0 allows SHA-3 only inside hardware integrity checks (FAQ v2.2, "Can I use SHA-3 as a hash?"), never in application code.
        ["SHA-3"] = new NeverApproved(RuleIds.PQC011, "SHA-384 and SHA-512 from FIPS 180-4 are", Classification.NotCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "SHA-384 / SHA-512 (FIPS 180-4)")),
        ["AES"] = new MinimumKeySize(RuleIds.PQC013, 256, Classification.NotCnsa1, Cnsa1Aes256),
        ["DES"] = new NeverApproved(RuleIds.PQC014, "AES-256 is", Classification.NotCnsa1, Cnsa1Aes256),
        ["3DES"] = new NeverApproved(RuleIds.PQC014, "AES-256 is", Classification.NotCnsa1, Cnsa1Aes256),
        ["RC2"] = new NeverApproved(RuleIds.PQC014, "AES-256 is", Classification.NotCnsa1, Cnsa1Aes256),
        ["ML-KEM"] = new AllowedParameterSets(
            RuleIds.PQC021,
            new[] { "ML-KEM-1024" },
            Classification.PqcBelowCnsa2,
            new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-KEM-1024"),
            "NIST IR 8547 recommends ML-KEM-768 as the general default; CNSA 2.0 requires ML-KEM-1024"),
        ["ML-DSA"] = new AllowedParameterSets(RuleIds.PQC021, new[] { "ML-DSA-87" }, Classification.PqcBelowCnsa2, new(Sources.CnsaFaq22, "CNSA 2.0 algorithms", "ML-DSA-87")),
        ["SLH-DSA"] = new NeverApproved(RuleIds.PQC021, "ML-DSA-87 is the CNSA 2.0 signature", Classification.NotCnsa2, new(Sources.CnsaFaq22, "Q: Can I use SLH-DSA (aka SPHINCS+) to sign software?", "not part of CNSA and is not approved for any use in NSS")),
        ["TLS"] = new MinimumTlsVersion(
            RuleIds.PQC004,
            "1.3",
            Classification.LegacyTls,
            new(Sources.NsaCsaPp264956, "Action 2: Move TLS services to TLS 1.3 with approved crypto profiles", "TLS 1.3"),
            "NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02"),
    };
}
