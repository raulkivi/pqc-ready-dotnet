using System.Globalization;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The algorithms a constant name selects in the Bouncy Castle name factories of <c>Org.BouncyCastle.Security</c>. There is one
/// table per factory class because each reads its own names: "DSA" is SHA-1 with DSA to <c>SignerUtilities</c> but DSA alone to
/// <c>GeneratorUtilities</c>.
/// Source: BouncyCastle.Cryptography 2.4.0, the name and OID maps of those classes (<c>AlgorithmMap</c>, <c>AlgorithmOidMap</c>,
/// <c>KpgAlgorithms</c>, <c>KgAlgorithms</c>, <c>Algorithms</c>), the <c>DigestAlgorithm</c> enum and the mechanism names the factory methods compare.
/// <c>BouncyCastleNameTableTests</c> checks every name against that assembly.
/// Each name yields the uses the typed API gives for the same algorithm; a signer name also yields its digest, as
/// "SHA256withRSA" builds <c>RsaDigestSigner</c> over <c>Sha256Digest</c>. Names of algorithms the catalog does not classify
/// (GOST3410, SM2, ECNR, ElGamal, ECIES, X25519, X448, RIPEMD, Keccak, SHAKE, ciphers other than AES, DES, Triple DES and RC2) are left out and yield no use.
/// "AES" states no key size, so its use is one only with the size a key or the generator default adds.
/// Matching ignores case, as Bouncy Castle does.
/// </summary>
internal sealed class BouncyCastleNameTable : IAlgorithmNameTable
{
    private static readonly AlgorithmUse Rsa = new("RSA");
    private static readonly AlgorithmUse Dsa = new("DSA");
    private static readonly AlgorithmUse Ecdsa = new("ECDSA");
    private static readonly AlgorithmUse Ecdh = new("ECDH");
    private static readonly AlgorithmUse Dh = new("DH");
    private static readonly AlgorithmUse EdDsa = new("EdDSA");
    private static readonly AlgorithmUse Aes = new("AES");
    private static readonly AlgorithmUse Aes128 = new("AES", KeySizeBits: 128);
    private static readonly AlgorithmUse Aes192 = new("AES", KeySizeBits: 192);
    private static readonly AlgorithmUse Aes256 = new("AES", KeySizeBits: 256);
    private static readonly AlgorithmUse Des = new("DES");
    private static readonly AlgorithmUse TripleDes = new("3DES");
    private static readonly AlgorithmUse Rc2 = new("RC2");

    // NIST arc 2.16.840.1.101.3.4.1: ECB, CBC, OFB, CFB, GCM and CCM, then the key wraps 5 and 8. AES-192 adds 20, AES-256 adds 40.
    private static readonly int[] AesModeOids = { 1, 2, 3, 4, 6, 7 };
    private static readonly int[] AesWrapOids = { 5, 8 };
    private static readonly string[] DesModeOids = { "1.3.14.3.2.6", "1.3.14.3.2.7", "1.3.14.3.2.8", "1.3.14.3.2.9" };

    // The spellings inside a signer name ("SHA256withRSA", "SHA-256withRSA"), then the ones DigestUtilities also accepts alone.
    private static readonly Digest Md5 = new(Hash("MD5", 128), new[] { "MD5" }, "1.2.840.113549.2.5");
    private static readonly Digest Sha1 = new(Hash("SHA-1", 160), new[] { "SHA1", "SHA-1" }, "SHA_1", "1.3.14.3.2.26", "1.2.840.113549.2.7", "1.3.6.1.5.5.8.1.2");
    private static readonly Digest Sha224 = new(Hash("SHA-2", 224), new[] { "SHA224", "SHA-224" }, "SHA_224", "2.16.840.1.101.3.4.2.4", "1.2.840.113549.2.8");
    private static readonly Digest Sha256 = new(Hash("SHA-2", 256), new[] { "SHA256", "SHA-256" }, "SHA_256", "2.16.840.1.101.3.4.2.1", "1.2.840.113549.2.9");
    private static readonly Digest Sha384 = new(Hash("SHA-2", 384), new[] { "SHA384", "SHA-384" }, "SHA_384", "2.16.840.1.101.3.4.2.2", "1.2.840.113549.2.10");
    private static readonly Digest Sha512 = new(Hash("SHA-2", 512), new[] { "SHA512", "SHA-512" }, "SHA_512", "2.16.840.1.101.3.4.2.3", "1.2.840.113549.2.11");
    private static readonly Digest Sha512t224 = new(Hash("SHA-2", 224), new[] { "SHA512(224)", "SHA-512(224)" }, "SHA-512/224", "SHA512/224", "SHA_512_224", "2.16.840.1.101.3.4.2.5");
    private static readonly Digest Sha512t256 = new(Hash("SHA-2", 256), new[] { "SHA512(256)", "SHA-512(256)" }, "SHA-512/256", "SHA512/256", "SHA_512_256", "2.16.840.1.101.3.4.2.6");
    private static readonly Digest Sha3t224 = new(Hash("SHA-3", 224), new[] { "SHA3-224" }, "SHA3_224", "2.16.840.1.101.3.4.2.7", "2.16.840.1.101.3.4.2.13");
    private static readonly Digest Sha3t256 = new(Hash("SHA-3", 256), new[] { "SHA3-256" }, "SHA3_256", "2.16.840.1.101.3.4.2.8", "2.16.840.1.101.3.4.2.14");
    private static readonly Digest Sha3t384 = new(Hash("SHA-3", 384), new[] { "SHA3-384" }, "SHA3_384", "2.16.840.1.101.3.4.2.9", "2.16.840.1.101.3.4.2.15");
    private static readonly Digest Sha3t512 = new(Hash("SHA-3", 512), new[] { "SHA3-512" }, "SHA3_512", "2.16.840.1.101.3.4.2.10", "2.16.840.1.101.3.4.2.16");

    // Digests Bouncy Castle signs with that the catalog does not classify: their signer names yield the signature use alone.
    private static readonly Digest Md2 = new(null, new[] { "MD2" });
    private static readonly Digest Md4 = new(null, new[] { "MD4" });
    private static readonly Digest Ripemd128 = new(null, new[] { "RIPEMD128" });
    private static readonly Digest Ripemd160 = new(null, new[] { "RIPEMD160" });
    private static readonly Digest Ripemd256 = new(null, new[] { "RIPEMD256" });

    private static readonly Digest[] ClassifiedDigests = { Md5, Sha1, Sha224, Sha256, Sha384, Sha512, Sha512t224, Sha512t256, Sha3t224, Sha3t256, Sha3t384, Sha3t512 };
    private static readonly Digest[] Sha1ToSha512 = { Sha1, Sha224, Sha256, Sha384, Sha512 };

    internal static readonly BouncyCastleNameTable Signers = SignerTable();
    internal static readonly BouncyCastleNameTable Digests = DigestTable();
    internal static readonly BouncyCastleNameTable Ciphers = CipherTable();
    internal static readonly BouncyCastleNameTable Wrappers = WrapperTable();
    internal static readonly BouncyCastleNameTable KeyGenerators = KeyGeneratorTable();
    internal static readonly BouncyCastleNameTable KeyPairGenerators = KeyPairGeneratorTable();
    internal static readonly BouncyCastleNameTable Agreements = AgreementTable();

    private readonly Dictionary<string, AlgorithmUse[]> byName = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<string, string> keyOf;

    private BouncyCastleNameTable(Func<string, string>? keyOf = null) => this.keyOf = keyOf ?? (name => name);

    /// <summary>Every name the table resolves.</summary>
    internal IEnumerable<string> Names => byName.Keys;

    public IReadOnlyList<AlgorithmUse> Find(string name) =>
        byName.TryGetValue(keyOf(name), out var uses) ? uses : Array.Empty<AlgorithmUse>();

    private static BouncyCastleNameTable SignerTable()
    {
        var table = new BouncyCastleNameTable();

        // PKCS #1 v1.5.
        foreach (var digest in new[] { Md2, Md4, Md5, Sha1, Sha224, Sha256, Sha384, Sha512, Sha512t224, Sha512t256, Sha3t224, Sha3t256, Sha3t384, Sha3t512, Ripemd128, Ripemd160, Ripemd256 })
        {
            table.AddSigner(Rsa, digest, "{0}withRSA", "{0}withRSAEncryption");
        }

        foreach (var digest in Sha1ToSha512)
        {
            table.AddSigner(Rsa, digest, "{0}withRSAandMGF1", "{0}withRSA/PSS", "{0}withRSASSA-PSS");
            table.AddSigner(Dsa, digest, "{0}withDSA", "{0}/DSA", "DSAwith{0}");
            foreach (var ecdsa in new[] { "ECDSA", "CVC-ECDSA", "PLAIN-ECDSA" })
            {
                table.AddSigner(Ecdsa, digest, "{0}with" + ecdsa, "{0}/" + ecdsa, ecdsa + "with{0}");
            }
        }

        foreach (var ecdsa in new[] { "ECDSA", "PLAIN-ECDSA" })
        {
            table.AddSigner(Ecdsa, Ripemd160, "{0}with" + ecdsa, "{0}/" + ecdsa, ecdsa + "with{0}");
        }

        // SignerUtilities builds X9.31 and ISO 9796-2 signers from these names outside its map.
        foreach (var digest in new[] { Sha1, Sha224, Sha256, Sha384, Sha512, Sha512t224, Sha512t256, Ripemd160 })
        {
            table.AddSigner(Rsa, digest, "{0}withRSA/X9.31");
        }

        table.Add(Uses(Rsa, Md5), "MD5withRSA/ISO9796-2");
        table.Add(Uses(Rsa, Sha1), "SHA1withRSA/ISO9796-2");
        table.Add(Uses(Rsa, Ripemd160), "RIPEMD160withRSA/ISO9796-2");

        // Bouncy Castle hashes with SHA-1 when a DSA, ECDSA or PSS name gives no digest. The NONE and RAW names of PKCS #1, DSA and
        // ECDSA sign a digest made elsewhere, so they carry no digest use.
        table.Add(Uses(Dsa, Sha1), "DSA", "SHA/DSA");
        table.Add(Uses(Ecdsa, Sha1), "ECDSA");
        table.Add(Uses(Rsa, Sha1), "PSSwithRSA", "RSASSA-PSS", "RSAPSS", "RAWRSASSA-PSS", "RAWRSAPSS", "NONEwithRSAPSS", "NONEwithRSASSA-PSS");
        table.Add(new[] { Rsa }, "RSA", "NONEwithRSA", "RSAwithNONE", "RAWRSA");
        table.Add(new[] { Dsa }, "NONEwithDSA", "DSAwithNONE", "RAWDSA");
        table.Add(new[] { Ecdsa }, "NONEwithECDSA", "ECDSAwithNONE", "NONEwithCVC-ECDSA", "CVC-ECDSAwithNONE", "NONEwithPLAIN-ECDSA", "PLAIN-ECDSAwithNONE");
        table.Add(new[] { EdDsa }, "Ed25519", "Ed25519ctx", "Ed25519ph", "Ed448", "Ed448ph", "1.3.101.112", "1.3.101.113");

        table.Add(Uses(Rsa, Md2), "1.2.840.113549.1.1.2");
        table.Add(Uses(Rsa, Md4), "1.2.840.113549.1.1.3", "1.3.14.3.2.2", "1.3.14.3.2.4");
        table.Add(Uses(Rsa, Md5), "1.2.840.113549.1.1.4", "1.3.14.3.2.3");
        table.Add(Uses(Rsa, Sha1), "1.2.840.113549.1.1.5", "1.3.14.3.2.29", "1.2.840.113549.1.1.10");
        table.Add(Uses(Rsa, Sha224), "1.2.840.113549.1.1.14");
        table.Add(Uses(Rsa, Sha256), "1.2.840.113549.1.1.11");
        table.Add(Uses(Rsa, Sha384), "1.2.840.113549.1.1.12");
        table.Add(Uses(Rsa, Sha512), "1.2.840.113549.1.1.13");
        table.Add(Uses(Rsa, Sha512t224), "1.2.840.113549.1.1.15");
        table.Add(Uses(Rsa, Sha512t256), "1.2.840.113549.1.1.16");
        table.Add(Uses(Rsa, Sha3t224), "2.16.840.1.101.3.4.3.13");
        table.Add(Uses(Rsa, Sha3t256), "2.16.840.1.101.3.4.3.14");
        table.Add(Uses(Rsa, Sha3t384), "2.16.840.1.101.3.4.3.15");
        table.Add(Uses(Rsa, Sha3t512), "2.16.840.1.101.3.4.3.16");
        table.Add(Uses(Rsa, Ripemd128), "1.3.36.3.3.1.3");
        table.Add(Uses(Rsa, Ripemd160), "1.3.36.3.3.1.2");
        table.Add(Uses(Rsa, Ripemd256), "1.3.36.3.3.1.4");
        table.Add(Uses(Dsa, Sha1), "1.2.840.10040.4.3", "1.3.14.3.2.27");
        table.Add(Uses(Dsa, Sha224), "2.16.840.1.101.3.4.3.1");
        table.Add(Uses(Dsa, Sha256), "2.16.840.1.101.3.4.3.2");
        table.Add(Uses(Dsa, Sha384), "2.16.840.1.101.3.4.3.3");
        table.Add(Uses(Dsa, Sha512), "2.16.840.1.101.3.4.3.4");
        table.Add(Uses(Ecdsa, Sha1), "1.2.840.10045.4.1", "1.3.36.3.3.2.1", "0.4.0.127.0.7.2.2.2.2.1", "0.4.0.127.0.7.1.1.4.1.1");
        table.Add(Uses(Ecdsa, Sha224), "1.2.840.10045.4.3.1", "0.4.0.127.0.7.2.2.2.2.2", "0.4.0.127.0.7.1.1.4.1.2");
        table.Add(Uses(Ecdsa, Sha256), "1.2.840.10045.4.3.2", "0.4.0.127.0.7.2.2.2.2.3", "0.4.0.127.0.7.1.1.4.1.3");
        table.Add(Uses(Ecdsa, Sha384), "1.2.840.10045.4.3.3", "0.4.0.127.0.7.2.2.2.2.4", "0.4.0.127.0.7.1.1.4.1.4");
        table.Add(Uses(Ecdsa, Sha512), "1.2.840.10045.4.3.4", "0.4.0.127.0.7.2.2.2.2.5", "0.4.0.127.0.7.1.1.4.1.5");
        table.Add(Uses(Ecdsa, Ripemd160), "1.3.36.3.3.2.2", "0.4.0.127.0.7.1.1.4.1.6");
        return table;
    }

    private static BouncyCastleNameTable DigestTable()
    {
        var table = new BouncyCastleNameTable();
        foreach (var digest in ClassifiedDigests)
        {
            table.Add(new[] { digest.Use! }, digest.InSignerNames.Concat(digest.AloneNames).ToArray());
        }

        return table;
    }

    // CipherUtilities reads "ALG/MODE/PADDING"; only the algorithm decides the use, as the typed engine reports no mode or padding.
    private static BouncyCastleNameTable CipherTable()
    {
        var table = new BouncyCastleNameTable(AlgorithmPart);
        table.Add(new[] { Rsa }, "RSA", "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.7");
        table.Add(new[] { Aes }, "AES");
        table.AddAesOids(AesModeOids);
        table.Add(new[] { Des }, "DES");
        table.Add(new[] { Des }, DesModeOids);
        table.Add(new[] { TripleDes }, "DESEDE", "TDEA", "1.3.14.3.2.17", "1.2.840.113549.3.7");
        table.Add(new[] { Rc2 }, "RC2", "1.2.840.113549.3.2");
        return table;
    }

    private static BouncyCastleNameTable WrapperTable()
    {
        var table = new BouncyCastleNameTable();
        table.Add(new[] { Aes }, "AESWRAP", "AESKW", "AESWRAPPAD", "AESKWP", "AESRFC5649WRAP");
        table.AddAesOids(AesWrapOids);
        table.Add(new[] { TripleDes }, "DESEDEWRAP", "TDEAWRAP", "DESEDERFC3217WRAP", "1.2.840.113549.1.9.16.3.6");
        return table;
    }

    private static BouncyCastleNameTable KeyGeneratorTable()
    {
        var table = new BouncyCastleNameTable();
        table.Add(new[] { Aes }, "AES", "AESWRAP", "RIJNDAEL");
        table.Add(new[] { Aes128 }, "AES128");
        table.Add(new[] { Aes192 }, "AES192");
        table.Add(new[] { Aes256 }, "AES256");
        table.AddAesOids(AesModeOids);
        table.AddAesOids(AesWrapOids);
        table.Add(new[] { Des }, "DES");
        table.Add(new[] { Des }, DesModeOids);
        table.Add(new[] { TripleDes }, "DESEDE", "DESEDEWRAP", "TDEA", "DESEDE3", "1.3.14.3.2.17", "1.2.840.113549.3.7", "1.2.840.113549.1.9.16.3.6");
        table.Add(new[] { Rc2 }, "RC2", "1.2.840.113549.3.2");
        return table;
    }

    // EC and ECDSA build the ECKeyPairGenerator the typed row reports as ECDSA. The other EC names, and the X9.63 and SEC scheme
    // OIDs that AgreementUtilities maps to ECDH, ECCDH and ECMQV, name key agreement. ECIES is left out: it is an encryption
    // scheme, and NIST IR 8547 Table 4 lists only "Elliptic Curve DH and MQV".
    private static BouncyCastleNameTable KeyPairGeneratorTable()
    {
        var table = new BouncyCastleNameTable();
        table.Add(new[] { Rsa }, "RSA", "RSASSA-PSS", "1.2.840.113549.1.1.1");
        table.Add(new[] { Dsa }, "DSA");
        table.Add(new[] { Dh }, "DH", "DiffieHellman");
        table.Add(new[] { Ecdsa }, "EC", "ECDSA");
        table.Add(
            new[] { Ecdh },
            "ECDH",
            "ECDHC",
            "ECMQV",
            "1.3.133.16.840.63.0.2",
            "1.3.133.16.840.63.0.3",
            "1.3.133.16.840.63.0.16",
            "1.3.132.1.11.0",
            "1.3.132.1.11.1",
            "1.3.132.1.11.2",
            "1.3.132.1.11.3",
            "1.3.132.1.14.0",
            "1.3.132.1.14.1",
            "1.3.132.1.14.2",
            "1.3.132.1.14.3",
            "1.3.132.1.15.0",
            "1.3.132.1.15.1",
            "1.3.132.1.15.2",
            "1.3.132.1.15.3");
        table.Add(new[] { EdDsa }, "Ed25519", "Ed25519ctx", "Ed25519ph", "1.3.101.112", "Ed448", "Ed448ph", "1.3.101.113");
        return table;
    }

    // ECDHC (cofactor ECDH) and ECMQV are ECDH to the catalog: NIST IR 8547 Table 4 lists "Elliptic Curve DH and MQV" as one row.
    private static BouncyCastleNameTable AgreementTable()
    {
        var table = new BouncyCastleNameTable();
        table.Add(new[] { Dh }, "DH", "DiffieHellman");
        table.Add(new[] { Ecdh }, "ECDH", "ECDHC", "ECCDH", "ECMQV");
        return table;
    }

    private static string AlgorithmPart(string transformation)
    {
        var slash = transformation.IndexOf('/');
        return slash < 0 ? transformation : transformation.Substring(0, slash);
    }

    private static AlgorithmUse Hash(string algorithm, int bits) => new(algorithm, HashOutputBits: bits);

    private static AlgorithmUse[] Uses(AlgorithmUse signature, Digest digest) =>
        digest.Use is { } hash ? new[] { signature, hash } : new[] { signature };

    private void Add(AlgorithmUse[] uses, params string[] names)
    {
        foreach (var name in names)
        {
            byName.Add(name, uses);
        }
    }

    private void AddAesOids(int[] last)
    {
        foreach (var number in last)
        {
            Add(new[] { Aes128 }, "2.16.840.1.101.3.4.1." + number.ToString(CultureInfo.InvariantCulture));
            Add(new[] { Aes192 }, "2.16.840.1.101.3.4.1." + (number + 20).ToString(CultureInfo.InvariantCulture));
            Add(new[] { Aes256 }, "2.16.840.1.101.3.4.1." + (number + 40).ToString(CultureInfo.InvariantCulture));
        }
    }

    private void AddSigner(AlgorithmUse signature, Digest digest, params string[] templates)
    {
        var uses = Uses(signature, digest);
        foreach (var template in templates)
        {
            foreach (var spelling in digest.InSignerNames)
            {
                byName.Add(string.Format(CultureInfo.InvariantCulture, template, spelling), uses);
            }
        }
    }

    /// <summary>A digest's names; <see cref="Use"/> is null when the catalog does not classify it.</summary>
    private sealed class Digest
    {
        internal Digest(AlgorithmUse? use, string[] inSignerNames, params string[] aloneNames)
        {
            Use = use;
            InSignerNames = inSignerNames;
            AloneNames = aloneNames;
        }

        internal AlgorithmUse? Use { get; }

        internal IReadOnlyList<string> InSignerNames { get; }

        internal IReadOnlyList<string> AloneNames { get; }
    }
}
