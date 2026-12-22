using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The algorithm a constant name selects, as <c>CryptoConfig.CreateFromName</c> and the other name-taking factories resolve it.
/// Source: the default name map in dotnet/runtime <c>CryptoConfig.cs</c> (<c>DefaultNameHT</c>, <c>DefaultOidHT</c>), which holds the
/// short names, the type full names and the OIDs. Only names of classified algorithms appear: "AES" and
/// "Rijndael" yield no use because only the key size decides AES and a name carries none; DES, Triple DES and RC2 are reported at any size.
/// A name carries no key size, so PQC010 never fires for it. Matching ignores case, as <c>CryptoConfig</c> does.
/// </summary>
internal sealed class AlgorithmNameTable : IAlgorithmNameTable
{
    internal static readonly AlgorithmNameTable Instance = new();

    private const string Bcl = "System.Security.Cryptography.";

    private static readonly Dictionary<string, AlgorithmUse> ByName = new(StringComparer.OrdinalIgnoreCase);

    static AlgorithmNameTable()
    {
        Add(new AlgorithmUse("RSA"), "RSA", Bcl + "RSA", Bcl + "AsymmetricAlgorithm", "1.2.840.113549.1.1.1");
        Add(new AlgorithmUse("DSA"), "DSA", Bcl + "DSA");
        Add(new AlgorithmUse("ECDSA"), "ECDsa", "ECDsaCng", Bcl + "ECDsaCng");
        Add(new AlgorithmUse("ECDH"), "ECDH", "ECDiffieHellman", "ECDiffieHellmanCng", Bcl + "ECDiffieHellmanCng");

        Add(new AlgorithmUse("DES"), "DES", Bcl + "DES");
        Add(new AlgorithmUse("RC2"), "RC2", Bcl + "RC2");
        Add(new AlgorithmUse("3DES"), "3DES", "TripleDES", "Triple DES", Bcl + "TripleDES", "MACTripleDES", Bcl + "MACTripleDES");

        // HashAlgorithm maps to SHA1 by default.
        Add(Hash("SHA-1", 160), "SHA", "SHA1", Bcl + "SHA1", Bcl + "HashAlgorithm", "1.3.14.3.2.26");
        Add(Hash("MD5", 128), "MD5", Bcl + "MD5", "1.2.840.113549.2.5");
        Add(Hash("SHA-2", 256), "SHA256", "SHA-256", Bcl + "SHA256", "2.16.840.1.101.3.4.2.1");
        Add(Hash("SHA-2", 384), "SHA384", "SHA-384", Bcl + "SHA384", "2.16.840.1.101.3.4.2.2");
        Add(Hash("SHA-2", 512), "SHA512", "SHA-512", Bcl + "SHA512", "2.16.840.1.101.3.4.2.3");

        // HMAC and KeyedHashAlgorithm map to HMACSHA1 by default.
        Add(Hash("SHA-1", 160), "HMACSHA1", Bcl + "HMACSHA1", Bcl + "HMAC", Bcl + "KeyedHashAlgorithm");
        Add(Hash("MD5", 128), "HMACMD5", Bcl + "HMACMD5");
        Add(Hash("SHA-2", 256), "HMACSHA256", Bcl + "HMACSHA256");
        Add(Hash("SHA-2", 384), "HMACSHA384", Bcl + "HMACSHA384");
        Add(Hash("SHA-2", 512), "HMACSHA512", Bcl + "HMACSHA512");
    }

    private AlgorithmNameTable()
    {
    }

    /// <summary>The use for a name or OID; empty when the name is not a classified algorithm.</summary>
    public IReadOnlyList<AlgorithmUse> Find(string name) => ByName.TryGetValue(name, out var use) ? new[] { use } : Array.Empty<AlgorithmUse>();

    private static AlgorithmUse Hash(string algorithm, int bits) => new(algorithm, HashOutputBits: bits);

    private static void Add(AlgorithmUse use, params string[] names)
    {
        foreach (var name in names)
        {
            ByName.Add(name, use);
        }
    }
}
