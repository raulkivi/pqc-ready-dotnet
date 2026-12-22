using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The algorithms behind the URIs that XML Signature and XML Encryption use. Sources: W3C "XML Encryption Syntax and Processing"
/// 1.1, W3C "XML Signature Syntax and Processing" 1.1 and RFC 6931. Matching is exact: a URI is case-sensitive.
/// </summary>
internal sealed class XmlAlgorithmTable : IAlgorithmNameTable
{
    internal static readonly XmlAlgorithmTable Instance = new();

    private const string Enc = "http://www.w3.org/2001/04/xmlenc#";
    private const string Enc11 = "http://www.w3.org/2009/xmlenc11#";
    private const string Dsig = "http://www.w3.org/2000/09/xmldsig#";
    private const string Dsig2007 = "http://www.w3.org/2007/05/xmldsig-more#";
    private const string DsigMore = "http://www.w3.org/2001/04/xmldsig-more#";

    private static readonly AlgorithmUse Sha1 = new("SHA-1", HashOutputBits: 160);
    private static readonly AlgorithmUse Md5 = new("MD5", HashOutputBits: 128);
    private static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);
    private static readonly AlgorithmUse Sha384 = new("SHA-2", HashOutputBits: 384);
    private static readonly AlgorithmUse Sha512 = new("SHA-2", HashOutputBits: 512);
    private static readonly AlgorithmUse Rsa = new("RSA");
    private static readonly AlgorithmUse Ecdsa = new("ECDSA");
    private static readonly AlgorithmUse Aes128 = new("AES", KeySizeBits: 128);
    private static readonly AlgorithmUse Aes192 = new("AES", KeySizeBits: 192);
    private static readonly AlgorithmUse Aes256 = new("AES", KeySizeBits: 256);
    private static readonly AlgorithmUse TripleDes = new("3DES");

    // The catalog's "RSA" row is the PKCS#1 one; "RSA-KeyTransport" is RSAES-OAEP.
    private static readonly AlgorithmUse RsaOaep = new("RSA-KeyTransport");

    private static readonly Dictionary<string, AlgorithmUse[]> ByUri = new(StringComparer.Ordinal)
    {
        [Enc + "des-cbc"] = new[] { new AlgorithmUse("DES") },
        [Enc + "tripledes-cbc"] = new[] { TripleDes },
        [Enc + "kw-tripledes"] = new[] { TripleDes },
        [Enc + "aes128-cbc"] = new[] { Aes128 },
        [Enc + "aes192-cbc"] = new[] { Aes192 },
        [Enc + "aes256-cbc"] = new[] { Aes256 },
        [Enc + "kw-aes128"] = new[] { Aes128 },
        [Enc + "kw-aes192"] = new[] { Aes192 },
        [Enc + "kw-aes256"] = new[] { Aes256 },
        [Enc11 + "aes128-gcm"] = new[] { Aes128 },
        [Enc11 + "aes192-gcm"] = new[] { Aes192 },
        [Enc11 + "aes256-gcm"] = new[] { Aes256 },
        [Enc + "rsa-1_5"] = new[] { Rsa },
        [Enc + "rsa-oaep-mgf1p"] = new[] { RsaOaep },

        // Not a W3C URI: Microsoft.IdentityModel.Tokens defines RsaOaepKeyWrap this way.
        [Enc + "rsa-oaep"] = new[] { RsaOaep },
        [Enc11 + "rsa-oaep"] = new[] { RsaOaep },
        [Enc + "sha256"] = new[] { Sha256 },
        [DsigMore + "sha384"] = new[] { Sha384 },
        [Enc + "sha512"] = new[] { Sha512 },
        [Dsig + "sha1"] = new[] { Sha1 },
        [DsigMore + "md5"] = new[] { Md5 },
        [Dsig + "hmac-sha1"] = new[] { Sha1 },
        [DsigMore + "hmac-md5"] = new[] { Md5 },
        [DsigMore + "hmac-sha256"] = new[] { Sha256 },
        [DsigMore + "hmac-sha384"] = new[] { Sha384 },
        [DsigMore + "hmac-sha512"] = new[] { Sha512 },
        [Dsig + "dsa-sha1"] = new[] { new AlgorithmUse("DSA"), Sha1 },
        [Dsig + "rsa-sha1"] = new[] { Rsa, Sha1 },
        [DsigMore + "rsa-md5"] = new[] { Rsa, Md5 },
        [DsigMore + "rsa-sha256"] = new[] { Rsa, Sha256 },
        [DsigMore + "rsa-sha384"] = new[] { Rsa, Sha384 },
        [DsigMore + "rsa-sha512"] = new[] { Rsa, Sha512 },
        [Dsig2007 + "sha256-rsa-MGF1"] = new[] { Rsa, Sha256 },
        [Dsig2007 + "sha384-rsa-MGF1"] = new[] { Rsa, Sha384 },
        [Dsig2007 + "sha512-rsa-MGF1"] = new[] { Rsa, Sha512 },
        [DsigMore + "ecdsa-sha1"] = new[] { Ecdsa, Sha1 },
        [DsigMore + "ecdsa-sha256"] = new[] { Ecdsa, Sha256 },
        [DsigMore + "ecdsa-sha384"] = new[] { Ecdsa, Sha384 },
        [DsigMore + "ecdsa-sha512"] = new[] { Ecdsa, Sha512 },
    };

    private XmlAlgorithmTable()
    {
    }

    public IReadOnlyList<AlgorithmUse> Find(string name) => ByUri.TryGetValue(name, out var uses) ? uses : Array.Empty<AlgorithmUse>();
}
