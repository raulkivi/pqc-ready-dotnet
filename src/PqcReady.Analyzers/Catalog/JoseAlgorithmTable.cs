using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The algorithms behind the names that JSON Web Tokens use. Source: RFC 7518 sections 3.1, 4.1 and 5.1. A name without a table entry
/// is looked up as an XML URI, because <c>Microsoft.IdentityModel.Tokens</c> accepts both. Matching is exact: the names are case-sensitive.
/// </summary>
internal sealed class JoseAlgorithmTable : IAlgorithmNameTable
{
    internal static readonly JoseAlgorithmTable Instance = new();

    private static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);
    private static readonly AlgorithmUse Sha384 = new("SHA-2", HashOutputBits: 384);
    private static readonly AlgorithmUse Sha512 = new("SHA-2", HashOutputBits: 512);
    private static readonly AlgorithmUse Rsa = new("RSA");
    private static readonly AlgorithmUse RsaOaep = new("RSA-KeyTransport");
    private static readonly AlgorithmUse Ecdh = new("ECDH");
    private static readonly AlgorithmUse Aes128 = new("AES", KeySizeBits: 128);
    private static readonly AlgorithmUse Aes192 = new("AES", KeySizeBits: 192);
    private static readonly AlgorithmUse Aes256 = new("AES", KeySizeBits: 256);

    private static readonly Dictionary<string, AlgorithmUse[]> ByName = new(StringComparer.Ordinal)
    {
        ["RS256"] = new[] { Rsa, Sha256 },
        ["RS384"] = new[] { Rsa, Sha384 },
        ["RS512"] = new[] { Rsa, Sha512 },
        ["PS256"] = new[] { Rsa, Sha256 },
        ["PS384"] = new[] { Rsa, Sha384 },
        ["PS512"] = new[] { Rsa, Sha512 },

        // Section 3.4 fixes the curve of each ECDSA name; the XML URIs leave it open.
        ["ES256"] = new[] { new AlgorithmUse("ECDSA", Curve: "P-256"), Sha256 },
        ["ES384"] = new[] { new AlgorithmUse("ECDSA", Curve: "P-384"), Sha384 },
        ["ES512"] = new[] { new AlgorithmUse("ECDSA", Curve: "P-521"), Sha512 },
        ["HS256"] = new[] { Sha256 },
        ["HS384"] = new[] { Sha384 },
        ["HS512"] = new[] { Sha512 },
        ["SHA256"] = new[] { Sha256 },
        ["SHA384"] = new[] { Sha384 },
        ["SHA512"] = new[] { Sha512 },
        ["RSA1_5"] = new[] { Rsa },
        ["RSA-OAEP"] = new[] { RsaOaep },
        ["RSA-OAEP-256"] = new[] { RsaOaep },
        ["ECDH-ES"] = new[] { Ecdh },
        ["ECDH-ES+A128KW"] = new[] { Ecdh, Aes128 },
        ["ECDH-ES+A192KW"] = new[] { Ecdh, Aes192 },
        ["ECDH-ES+A256KW"] = new[] { Ecdh, Aes256 },
        ["A128KW"] = new[] { Aes128 },
        ["A192KW"] = new[] { Aes192 },
        ["A256KW"] = new[] { Aes256 },
        ["A128GCM"] = new[] { Aes128 },
        ["A192GCM"] = new[] { Aes192 },
        ["A256GCM"] = new[] { Aes256 },
        ["A128CBC-HS256"] = new[] { Aes128, Sha256 },
        ["A192CBC-HS384"] = new[] { Aes192, Sha384 },
        ["A256CBC-HS512"] = new[] { Aes256, Sha512 },
    };

    private JoseAlgorithmTable()
    {
    }

    public IReadOnlyList<AlgorithmUse> Find(string name) => ByName.TryGetValue(name, out var uses) ? uses : XmlAlgorithmTable.Instance.Find(name);
}
