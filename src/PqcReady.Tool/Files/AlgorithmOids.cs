using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>Object identifiers of public keys and signature algorithms, mapped to catalog names. Data only.</summary>
public static class AlgorithmOids
{
    private static readonly Dictionary<string, AlgorithmUse> PublicKeys = new(StringComparer.Ordinal)
    {
        ["1.3.101.112"] = new("EdDSA", ParameterSet: "Ed25519"),
        ["1.3.101.113"] = new("EdDSA", ParameterSet: "Ed448"),
        ["2.16.840.1.101.3.4.3.17"] = new("ML-DSA", ParameterSet: "ML-DSA-44"),
        ["2.16.840.1.101.3.4.3.18"] = new("ML-DSA", ParameterSet: "ML-DSA-65"),
        ["2.16.840.1.101.3.4.3.19"] = new("ML-DSA", ParameterSet: "ML-DSA-87"),
        ["2.16.840.1.101.3.4.4.1"] = new("ML-KEM", ParameterSet: "ML-KEM-512"),
        ["2.16.840.1.101.3.4.4.2"] = new("ML-KEM", ParameterSet: "ML-KEM-768"),
        ["2.16.840.1.101.3.4.4.3"] = new("ML-KEM", ParameterSet: "ML-KEM-1024"),
    };

    // The sha*WithRSAEncryption OIDs fix the padding to PKCS#1 v1.5 (RFC 8017 appendix A.2.4), so the family is known here.
    private const string Pkcs1 = "RSASSA-PKCS1";

    private static readonly Dictionary<string, SignatureAlgorithm> Signatures = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.5"] = new("SHA1withRSA", new("RSA", HashOutputBits: 160), Pkcs1),
        ["1.2.840.113549.1.1.14"] = new("SHA224withRSA", new("RSA", HashOutputBits: 224), Pkcs1),
        ["1.2.840.113549.1.1.11"] = new("SHA256withRSA", new("RSA", HashOutputBits: 256), Pkcs1),
        ["1.2.840.113549.1.1.12"] = new("SHA384withRSA", new("RSA", HashOutputBits: 384), Pkcs1),
        ["1.2.840.113549.1.1.13"] = new("SHA512withRSA", new("RSA", HashOutputBits: 512), Pkcs1),
        ["1.2.840.113549.1.1.10"] = new("RSASSA-PSS", new("RSA"), "RSASSA-PSS"),
        ["1.2.840.10045.4.1"] = new("SHA1withECDSA", new("ECDSA", HashOutputBits: 160)),
        ["1.2.840.10045.4.3.1"] = new("SHA224withECDSA", new("ECDSA", HashOutputBits: 224)),
        ["1.2.840.10045.4.3.2"] = new("SHA256withECDSA", new("ECDSA", HashOutputBits: 256)),
        ["1.2.840.10045.4.3.3"] = new("SHA384withECDSA", new("ECDSA", HashOutputBits: 384)),
        ["1.2.840.10045.4.3.4"] = new("SHA512withECDSA", new("ECDSA", HashOutputBits: 512)),
        ["1.2.840.10040.4.3"] = new("SHA1withDSA", new("DSA", HashOutputBits: 160)),
        ["2.16.840.1.101.3.4.3.2"] = new("SHA256withDSA", new("DSA", HashOutputBits: 256)),
        ["1.3.101.112"] = new("Ed25519", new("EdDSA", ParameterSet: "Ed25519")),
        ["1.3.101.113"] = new("Ed448", new("EdDSA", ParameterSet: "Ed448")),
        ["2.16.840.1.101.3.4.3.17"] = new("ML-DSA-44", new("ML-DSA", ParameterSet: "ML-DSA-44")),
        ["2.16.840.1.101.3.4.3.18"] = new("ML-DSA-65", new("ML-DSA", ParameterSet: "ML-DSA-65")),
        ["2.16.840.1.101.3.4.3.19"] = new("ML-DSA-87", new("ML-DSA", ParameterSet: "ML-DSA-87")),
    };

    private static readonly Dictionary<string, AlgorithmUse> Digests = new(StringComparer.Ordinal)
    {
        ["2.16.840.1.101.3.4.2.1"] = new("SHA-2", HashOutputBits: 256),
        ["2.16.840.1.101.3.4.2.2"] = new("SHA-2", HashOutputBits: 384),
        ["2.16.840.1.101.3.4.2.3"] = new("SHA-2", HashOutputBits: 512),
        ["2.16.840.1.101.3.4.2.8"] = new("SHA-3", HashOutputBits: 256),
        ["2.16.840.1.101.3.4.2.9"] = new("SHA-3", HashOutputBits: 384),
        ["2.16.840.1.101.3.4.2.10"] = new("SHA-3", HashOutputBits: 512),
        ["1.3.14.3.2.26"] = new("SHA-1", HashOutputBits: 160),
        ["1.2.840.113549.2.5"] = new("MD5", HashOutputBits: 128),
    };

    public const string Rsa = "1.2.840.113549.1.1.1";
    public const string EcPublicKey = "1.2.840.10045.2.1";
    public const string Dsa = "1.2.840.10040.4.1";

    /// <summary>PKCS#3 dhKeyAgreement.</summary>
    public const string DhKeyAgreement = "1.2.840.113549.1.3.1";

    /// <summary>X9.42 dhpublicnumber.</summary>
    public const string DhPublicNumber = "1.2.840.10046.2.1";

    /// <summary>Keys whose OID alone names the parameter set; RSA, EC and DSA need the key itself.</summary>
    public static AlgorithmUse? PublicKey(string? oid) => oid is not null && PublicKeys.TryGetValue(oid, out var use) ? use : null;

    public static SignatureAlgorithm? Signature(string? oid) => oid is not null && Signatures.TryGetValue(oid, out var signature) ? signature : null;

    public static AlgorithmUse? Digest(string? oid) => oid is not null && Digests.TryGetValue(oid, out var use) ? use : null;
}
