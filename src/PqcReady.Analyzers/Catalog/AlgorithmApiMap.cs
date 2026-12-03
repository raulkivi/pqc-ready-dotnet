using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Maps APIs to the algorithm they instantiate. Data only, so every rule reuses it
/// and a new API is a new row, not new analyzer logic.
/// </summary>
internal static class AlgorithmApiMap
{
    private const string Bcl = "System.Security.Cryptography.";
    private const string BcGenerators = "Org.BouncyCastle.Crypto.Generators.";
    private const string BcEngines = "Org.BouncyCastle.Crypto.Engines.";
    private const string BcSigners = "Org.BouncyCastle.Crypto.Signers.";
    private const string BcAgreement = "Org.BouncyCastle.Crypto.Agreement.";

    internal enum Access
    {
        /// <summary>A static method named <c>Create</c>.</summary>
        StaticCreate,

        /// <summary>Any constructor.</summary>
        Constructor,

        /// <summary>Any constructor or static method.</summary>
        Any,

        /// <summary>A static property named by <see cref="Entry.Member"/>.</summary>
        StaticProperty,
    }

    internal readonly struct Entry
    {
        public Entry(string metadataName, Access access, string algorithm, string? member = null)
        {
            MetadataName = metadataName;
            Access = access;
            Algorithm = algorithm;
            Member = member;
        }

        public string MetadataName { get; }
        public Access Access { get; }
        public string Algorithm { get; }
        public string? Member { get; }
    }

    internal static readonly Entry[] QuantumVulnerable =
    {
        new(Bcl + "RSA", Access.StaticCreate, "RSA"),
        new(Bcl + "RSACryptoServiceProvider", Access.Constructor, "RSA"),
        new(Bcl + "RSACng", Access.Constructor, "RSA"),
        new(Bcl + "RSAOpenSsl", Access.Constructor, "RSA"),
        new(Bcl + "DSA", Access.StaticCreate, "DSA"),
        new(Bcl + "DSACryptoServiceProvider", Access.Constructor, "DSA"),
        new(Bcl + "DSACng", Access.Constructor, "DSA"),
        new(Bcl + "DSAOpenSsl", Access.Constructor, "DSA"),
        new(Bcl + "ECDsa", Access.StaticCreate, "ECDSA"),
        new(Bcl + "ECDsaCng", Access.Constructor, "ECDSA"),
        new(Bcl + "ECDsaOpenSsl", Access.Constructor, "ECDSA"),
        new(Bcl + "ECDiffieHellman", Access.StaticCreate, "ECDH"),
        new(Bcl + "ECDiffieHellmanCng", Access.Constructor, "ECDH"),
        new(Bcl + "ECDiffieHellmanOpenSsl", Access.Constructor, "ECDH"),

        new(BcGenerators + "RsaKeyPairGenerator", Access.Constructor, "RSA"),
        new(BcGenerators + "DsaKeyPairGenerator", Access.Constructor, "DSA"),
        new(BcGenerators + "ECKeyPairGenerator", Access.Constructor, "ECDSA"),
        new(BcGenerators + "DHKeyPairGenerator", Access.Constructor, "DH"),
        new(BcGenerators + "DHBasicKeyPairGenerator", Access.Constructor, "DH"),
        new(BcEngines + "RsaEngine", Access.Constructor, "RSA"),
        new(BcEngines + "RsaBlindedEngine", Access.Constructor, "RSA"),
        new(BcSigners + "ECDsaSigner", Access.Constructor, "ECDSA"),
        new(BcSigners + "DsaSigner", Access.Constructor, "DSA"),
        new(BcSigners + "RsaDigestSigner", Access.Constructor, "RSA"),
        new(BcAgreement + "ECDHBasicAgreement", Access.Constructor, "ECDH"),
        new(BcAgreement + "ECDHCBasicAgreement", Access.Constructor, "ECDH"),
        new(BcAgreement + "DHBasicAgreement", Access.Constructor, "DH"),
    };

    /// <summary>EdDSA rows. The classifier maps this algorithm to PQC003, not PQC001.</summary>
    internal static readonly Entry[] EdDsa =
    {
        new("NSec.Cryptography.SignatureAlgorithm", Access.StaticProperty, "EdDSA", "Ed25519"),
        new("NSec.Cryptography.Ed25519", Access.Any, "EdDSA"),
        new(BcGenerators + "Ed25519KeyPairGenerator", Access.Constructor, "EdDSA"),
        new(BcGenerators + "Ed448KeyPairGenerator", Access.Constructor, "EdDSA"),
        new(BcSigners + "Ed25519Signer", Access.Constructor, "EdDSA"),
        new(BcSigners + "Ed448Signer", Access.Constructor, "EdDSA"),
        new(BcSigners + "Ed25519phSigner", Access.Constructor, "EdDSA"),
        new(BcSigners + "Ed25519ctxSigner", Access.Constructor, "EdDSA"),
        new("Chaos.NaCl.Ed25519", Access.Any, "EdDSA"),
    };

    /// <summary>
    /// Key-size carriers that are not generators themselves, so PQC001 must not fire on them.
    /// <c>RsaKeyGenerationParameters</c> always feeds <c>RsaKeyPairGenerator</c>, which PQC001 already reports.
    /// </summary>
    internal static readonly Entry[] KeySizeCarriers =
    {
        new("Org.BouncyCastle.Crypto.Parameters.RsaKeyGenerationParameters", Access.Constructor, "RSA"),
    };

    /// <summary>
    /// Post-quantum factories. <c>CompositeMLDsa</c> is listed as "ML-DSA": the catalog has no composite row,
    /// and a composite key always embeds an ML-DSA component.
    /// </summary>
    internal static readonly Entry[] Pqc =
    {
        new(Bcl + "MLDsa", Access.Any, "ML-DSA"),
        new(Bcl + "MLKem", Access.Any, "ML-KEM"),
        new(Bcl + "SlhDsa", Access.Any, "SLH-DSA"),
        new(Bcl + "CompositeMLDsa", Access.Any, "ML-DSA"),
    };

    /// <summary>Algorithm for an API that takes a key size: the quantum-vulnerable rows plus <see cref="KeySizeCarriers"/>.</summary>
    internal static string? MatchKeySized(Compilation compilation, ISymbol target) =>
        Match(compilation, target) ?? MatchAmong(KeySizeCarriers, compilation, target);

    /// <summary>Algorithm name when <paramref name="target"/> is a post-quantum factory; otherwise null.</summary>
    internal static string? MatchPqc(Compilation compilation, ISymbol target) => MatchAmong(Pqc, compilation, target);

    private static string? MatchAmong(Entry[] entries, Compilation compilation, ISymbol target)
    {
        foreach (var entry in entries)
        {
            if (IsMatch(compilation, entry, target))
            {
                return entry.Algorithm;
            }
        }

        return null;
    }

    /// <summary>Returns the algorithm name when <paramref name="target"/> is a mapped API; otherwise null.</summary>
    internal static string? Match(Compilation compilation, ISymbol target)
    {
        foreach (var entries in new[] { QuantumVulnerable, EdDsa })
        {
            foreach (var entry in entries)
            {
                if (IsMatch(compilation, entry, target))
                {
                    return entry.Algorithm;
                }
            }
        }

        return null;
    }

    private static bool IsMatch(Compilation compilation, Entry entry, ISymbol target)
    {
        var type = compilation.GetTypeByMetadataName(entry.MetadataName);
        if (type is null || !SymbolEqualityComparer.Default.Equals(target.ContainingType, type))
        {
            return false;
        }

        return entry.Access switch
        {
            Access.StaticCreate => target is IMethodSymbol { IsStatic: true, Name: "Create" },
            Access.Constructor => target is IMethodSymbol { MethodKind: MethodKind.Constructor },
            Access.Any => target is IMethodSymbol { MethodKind: MethodKind.Constructor } or IMethodSymbol { IsStatic: true },
            Access.StaticProperty => target is IPropertySymbol { IsStatic: true } property && property.Name == entry.Member,
            _ => false,
        };
    }
}
