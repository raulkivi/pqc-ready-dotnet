using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Every API the analyzers recognize, as rows. <see cref="AlgorithmApiMap"/> is the only lookup over them.
/// Default key sizes: learn.microsoft.com for <c>RSACng()</c> and <c>RSAOpenSsl()</c> ("a random 2048-bit key pair") and
/// <c>RSACryptoServiceProvider()</c> ("a 1024-bit ephemeral key"); <c>RSA.Create()</c> returns <c>RSABCrypt</c> on Windows and
/// <c>RSAOpenSsl</c> on Linux, both 2048 (dotnet/runtime <c>RSA.Create.*.cs</c>). On .NET Framework (<c>RSA</c> defined in
/// <c>mscorlib</c>) <c>RSA.Create()</c> returns <c>RSACryptoServiceProvider</c> with 1024 bits, probed on 4.8.1 in a CI run.
/// <c>DSA.Create()</c> has no documented default.
/// </summary>
internal static class ApiCatalog
{
    private const string Bcl = "System.Security.Cryptography.";
    private const string WifTokens = "System.IdentityModel.Tokens.";
    private const string MsTokens = "Microsoft.IdentityModel.Tokens.";
    private const string BcGenerators = "Org.BouncyCastle.Crypto.Generators.";
    private const string BcEngines = "Org.BouncyCastle.Crypto.Engines.";
    private const string BcSigners = "Org.BouncyCastle.Crypto.Signers.";
    private const string BcAgreement = "Org.BouncyCastle.Crypto.Agreement.";
    private const string BcSecurity = "Org.BouncyCastle.Security.";
    private const string BcDhGroups = BcAgreement + "DHStandardGroups";
    private const string SslProtocols = "System.Security.Authentication.SslProtocols";
    private const string SecurityProtocolType = "System.Net.SecurityProtocolType";

    // Declared before Rows: static fields initialize in source order.
    private static readonly AlgorithmUse EdDsa = new("EdDSA");

    internal static readonly ApiRow[] Rows =
    {
        // Quantum-vulnerable key factories (PQC001; the catalog rows map DSA to PQC007).
        Create(Bcl + "RSA", "RSA", defaultBits: 2048, frameworkDefault: new FrameworkDefault("mscorlib", 1024)),
        Constructor(Bcl + "RSACryptoServiceProvider", "RSA", defaultBits: 1024),
        Constructor(Bcl + "RSACng", "RSA", defaultBits: 2048),
        Constructor(Bcl + "RSAOpenSsl", "RSA", defaultBits: 2048),
        Create(Bcl + "DSA", "DSA"),
        Constructor(Bcl + "DSACryptoServiceProvider", "DSA"),
        Constructor(Bcl + "DSACng", "DSA"),
        Constructor(Bcl + "DSAOpenSsl", "DSA"),
        Create(Bcl + "ECDsa", "ECDSA"),
        Constructor(Bcl + "ECDsaCng", "ECDSA"),
        Constructor(Bcl + "ECDsaOpenSsl", "ECDSA"),
        Create(Bcl + "ECDiffieHellman", "ECDH"),
        Constructor(Bcl + "ECDiffieHellmanCng", "ECDH"),
        Constructor(Bcl + "ECDiffieHellmanOpenSsl", "ECDH"),
        Constructor(BcGenerators + "RsaKeyPairGenerator", "RSA"),
        Constructor(BcGenerators + "DsaKeyPairGenerator", "DSA"),
        Constructor(BcGenerators + "ECKeyPairGenerator", "ECDSA"),
        Constructor(BcGenerators + "DHKeyPairGenerator", "DH"),
        Constructor(BcGenerators + "DHBasicKeyPairGenerator", "DH"),
        Constructor(BcEngines + "RsaEngine", "RSA"),
        Constructor(BcEngines + "RsaBlindedEngine", "RSA"),
        Constructor(BcSigners + "ECDsaSigner", "ECDSA"),
        Constructor(BcSigners + "DsaSigner", "DSA"),
        Constructor(BcSigners + "RsaDigestSigner", "RSA"),
        Constructor(BcAgreement + "ECDHBasicAgreement", "ECDH"),
        // Cofactor ECDH and EC MQV are ECDH to the catalog: NIST IR 8547 Table 4 has one row, "Elliptic Curve DH and MQV [SP80056A]".
        Constructor(BcAgreement + "ECDHCBasicAgreement", "ECDH"),
        Constructor(BcAgreement + "ECMqvBasicAgreement", "ECDH"),
        Constructor(BcAgreement + "DHBasicAgreement", "DH"),

        // EdDSA key factories; the catalog row maps EdDSA to PQC003.
        new("NSec.Cryptography.SignatureAlgorithm", ApiAccess.StaticProperty, "Ed25519", ApiRole.KeyFactory, "EdDSA"),
        Factory("NSec.Cryptography.Ed25519", "EdDSA"),
        Constructor(BcGenerators + "Ed25519KeyPairGenerator", "EdDSA"),
        Constructor(BcGenerators + "Ed448KeyPairGenerator", "EdDSA"),
        Constructor(BcSigners + "Ed25519Signer", "EdDSA"),
        Constructor(BcSigners + "Ed448Signer", "EdDSA"),
        Constructor(BcSigners + "Ed25519phSigner", "EdDSA"),
        Constructor(BcSigners + "Ed25519ctxSigner", "EdDSA"),
        Factory("Chaos.NaCl.Ed25519", "EdDSA"),

        // X25519 and X448 key agreement; the catalog rows map them to PQC006.
        new("NSec.Cryptography.KeyAgreementAlgorithm", ApiAccess.StaticProperty, "X25519", ApiRole.KeyFactory, "X25519"),
        Factory("NSec.Cryptography.X25519", "X25519"),
        Constructor(BcGenerators + "X25519KeyPairGenerator", "X25519"),
        Constructor(BcGenerators + "X448KeyPairGenerator", "X448"),
        Constructor(BcAgreement + "X25519Agreement", "X25519"),
        Constructor(BcAgreement + "X448Agreement", "X448"),
        Factory("Chaos.NaCl.MontgomeryCurve25519", "X25519"),

        // Pairing-based cryptography (PQC008). .NET and Bouncy Castle have no pairing API, so these are the libraries that do.
        // Names read from the assembly metadata of each package; a library that also does other work is listed type by type.
        Pairing("CkzgLib.Ckzg"), // Ckzg.Bindings
        Pairing("Nethermind.Crypto.Bls"), // Nethermind.Crypto.Bls, with its nested types
        Pairing("Nethermind.MclBindings"), // Nethermind.MclBindings
        Pairing("Nethermind.Crypto.Pairings"), // Nethermind.Crypto.Pairings
        Pairing("Neo.Cryptography.BLS12_381"), // Neo.Cryptography.BLS12_381
        Pairing("MCL.BLS12_381.Net"), // MCL.BLS12_381.Net
        Pairing("Nethereum.Signer.Bls"), // Nethereum.Signer.Bls and Nethereum.Signer.Bls.Herumi
        Pairing("mcl.BLS"), // Nethereum.Signer.Bls.Herumi
        Pairing("Nethereum.EVM.Precompiles.Kzg"), // Nethereum.EVM.Precompiles.Kzg
        Pairing("Nethereum.ZkProofsVerifier.Groth16.Groth16Verifier"), // Nethereum.ZkProofsVerifier
        Pairing("Nethereum.ZkProofsVerifier.Circom.CircomGroth16Adapter"), // Nethereum.ZkProofsVerifier
        Pairing("Nethereum.EVM.Precompiles.Backends.DefaultBn128Backend"), // Nethereum.EVM.Precompiles
        Pairing("Nethereum.EVM.Precompiles.Backends.ManagedBn254Backend"), // Nethereum.EVM.Precompiles
        Pairing("NetCrypto.DefaultBbsCryptoProvider"), // NetCrypto
        Pairing("Lumoin.Veridical.Bbs"), // Lumoin.Veridical.Bbs
        Pairing("BbsSignatures.BbsSignatureService"), // BbsSignatures
        Pairing("BbsSignatures.IBbsSignatureService"),
        Pairing("BbsSignatures.BlsKeyPair"),
        Pairing("BbsSignatures.BlindedBlsKeyPair"),
        Pairing("E4A.PostGuard.PostGuard"), // E4A.PostGuard: identity-based encryption
        Pairing("Cortex.Cryptography.BLS"), // Cortex.Cryptography.BLS
        Pairing("Cortex.Cryptography.BLSHerumi"),
        Pairing("Cortex.Cryptography.BLSApi"),
        Pairing("Cortex.Cryptography.Bls384Interop"),
        Pairing("chia.dotnet.bls.PrivateKey"), // chia.dotnet.bls
        Pairing("chia.dotnet.bls.JacobianPoint"),
        Pairing("chia.dotnet.bls.AffinePoint"),
        Pairing("chia.dotnet.bls.AugSchemeMPL"),
        Pairing("chia.dotnet.bls.BasicSchemeMPL"),
        Pairing("chia.dotnet.bls.PopSchemeMPL"),
        Pairing("chia.dotnet.bls.Pairing"),
        Pairing("Planetarium.Cryptography.BLS12_381"), // Planetarium.Cryptography.BLS12_381
        Pairing("Groth16.Net"), // Groth16.Net
        Pairing("Bn254.Net.Bn254"), // Bn254.Net
        Pairing("EthKZG.EthKZG"), // EthKZG.Bindings
        Pairing("SolSharp.Wallet.BlsKeypair"), // SolSharp
        Pairing("SolSharp.Wallet.BlsPublicKey"),
        Pairing("SolSharp.Wallet.BlsSignature"),
        Pairing("SolSharp.Wallet.BlsProofOfPossession"),
        Pairing("SolSharp.Wallet.BlsPopVerifiedPublicKey"),
        Pairing("SolSharp.Wallet.BlsAggregatePublicKey"),

        // Deprecated Diffie-Hellman groups (PQC015): by field, or by a constant prime. Bouncy Castle 1.8.8 and later have no rfc5114 fields.
        new(BcDhGroups, ApiAccess.Field, "rfc5114_1024_160", ApiRole.DhGroup, "DH-Group-22"),
        new(BcDhGroups, ApiAccess.Field, "rfc5114_2048_224", ApiRole.DhGroup, "DH-Group-23"),
        new(BcDhGroups, ApiAccess.Field, "rfc5114_2048_256", ApiRole.DhGroup, "DH-Group-24"),
        new("Org.BouncyCastle.Crypto.Parameters.DHParameters", ApiAccess.Constructor, null, ApiRole.DhPrime, parameter: "p"),
        new("Org.BouncyCastle.Math.BigInteger", ApiAccess.Constructor, null, ApiRole.BigInteger, parameter: "str"),

        // Post-quantum factories (PQC020).
        Factory(Bcl + "MLDsa", "ML-DSA"),
        Factory(Bcl + "MLKem", "ML-KEM"),
        Factory(Bcl + "SlhDsa", "SLH-DSA"),
        // A composite key always embeds an ML-DSA component, so the factory is ML-DSA inventory. IsAlgorithmSupported is the
        // only static method that creates no key; the IsSupported properties of all four types are not factory members.
        Factory(Bcl + "CompositeMLDsa", "ML-DSA", except: "IsAlgorithmSupported"),

        // DES, Triple DES and RC2 (PQC014).
        Create(Bcl + "RC2", "RC2"),
        Constructor(Bcl + "RC2CryptoServiceProvider", "RC2"),
        Constructor(BcEngines + "RC2Engine", "RC2"),
        Constructor(BcEngines + "RC2WrapEngine", "RC2"),
        Create(Bcl + "DES", "DES"),
        Constructor(Bcl + "DESCryptoServiceProvider", "DES"),
        Constructor(Bcl + "MACTripleDES", "3DES"),
        Constructor(BcEngines + "DesEngine", "DES"),
        Constructor(BcGenerators + "DesKeyGenerator", "DES"),
        Constructor(BcEngines + "DesEdeEngine", "3DES"),
        Constructor(BcEngines + "DesEdeWrapEngine", "3DES"),
        Constructor(BcGenerators + "DesEdeKeyGenerator", "3DES"),
        Create(Bcl + "TripleDES", "3DES"),
        Constructor(Bcl + "TripleDESCryptoServiceProvider", "3DES"),
        Constructor(Bcl + "TripleDESCng", "3DES"),

        // Key sizes outside a factory. RsaKeyGenerationParameters always feeds RsaKeyPairGenerator, which PQC001 reports.
        new("Org.BouncyCastle.Crypto.Parameters.RsaKeyGenerationParameters", ApiAccess.Constructor, null, ApiRole.KeyBits, "RSA", parameter: "strength"),
        new(Bcl + "RSA", ApiAccess.InstanceProperty, "KeySize", ApiRole.KeyBits, "RSA"),
        new(Bcl + "Aes", ApiAccess.InstanceProperty, "KeySize", ApiRole.KeyBits, "AES"),
        new(Bcl + "AesGcm", ApiAccess.Constructor, null, ApiRole.KeyBytes, "AES", parameter: "key"),
        new(Bcl + "AesCcm", ApiAccess.Constructor, null, ApiRole.KeyBytes, "AES", parameter: "key"),
        new(Bcl + "Aes", ApiAccess.InstanceProperty, "Key", ApiRole.KeyBytes, "AES"),
        // Declared on SymmetricAlgorithm; matching through the receiver type keeps DES and the others out.
        new(Bcl + "Aes", ApiAccess.InstanceMethod, "CreateEncryptor", ApiRole.KeyBytes, "AES", parameter: "rgbKey"),
        new(Bcl + "Aes", ApiAccess.InstanceMethod, "CreateDecryptor", ApiRole.KeyBytes, "AES", parameter: "rgbKey"),
        new(Bcl + "Aes", ApiAccess.InstanceMethod, "SetKey", ApiRole.KeyBytes, "AES", parameter: "key"),
        // Rijndael with its default 128-bit block is AES; RijndaelManaged derives from Rijndael, not from Aes.
        new(Bcl + "Rijndael", ApiAccess.InstanceProperty, "KeySize", ApiRole.KeyBits, "AES"),
        new(Bcl + "Rijndael", ApiAccess.InstanceProperty, "Key", ApiRole.KeyBytes, "AES"),
        new(Bcl + "Rijndael", ApiAccess.InstanceMethod, "CreateEncryptor", ApiRole.KeyBytes, "AES", parameter: "rgbKey"),
        new(Bcl + "Rijndael", ApiAccess.InstanceMethod, "CreateDecryptor", ApiRole.KeyBytes, "AES", parameter: "rgbKey"),
        new(Bcl + "Rijndael", ApiAccess.InstanceMethod, "SetKey", ApiRole.KeyBytes, "AES", parameter: "key"),
        new(Bcl + "RandomNumberGenerator", ApiAccess.StaticMethod, "GetBytes", ApiRole.SizedBytes, parameter: "count"),
        new(BcSecurity + "SecureRandom", ApiAccess.StaticMethod, "GetNextBytes", ApiRole.SizedBytes, parameter: "length"),

        // Bouncy Castle AES (PQC013): BouncyCastleKeys joins the engine and the key at Init. AesFastEngine exists in 1.x only.
        AesEngine("AesEngine"),
        AesEngine("AesFastEngine"),
        AesEngine("AesLightEngine"),
        AesEngine("AesWrapEngine"),
        AesEngine("AesWrapPadEngine"),
        AesEngine("RijndaelEngine"),
        new("Org.BouncyCastle.Crypto.AesUtilities", ApiAccess.StaticMethod, "CreateEngine", ApiRole.CipherEngine, "AES"),
        new("Org.BouncyCastle.Crypto.Parameters.KeyParameter", ApiAccess.Constructor, null, ApiRole.KeyMaterial, parameter: "key"),
        new(BcSecurity + "ParameterUtilities", ApiAccess.StaticMethod, "CreateKeyParameter", ApiRole.KeyMaterial, parameter: "keyBytes", names: BouncyCastleNameTable.KeyGenerators),
        new("Org.BouncyCastle.Crypto.KeyGenerationParameters", ApiAccess.Constructor, null, ApiRole.KeyStrength, parameter: "strength"),

        // Curves. Bouncy Castle lookups are reported as ECDSA: the algorithm is unknown there, and ECDSA and ECDH share the allowed curves.
        new(Bcl + "ECDsa", ApiAccess.InstanceMethod, "GenerateKey", ApiRole.CurveConsumer, "ECDSA"),
        new(Bcl + "ECDiffieHellman", ApiAccess.InstanceMethod, "GenerateKey", ApiRole.CurveConsumer, "ECDH"),
        new(Bcl + "ECDsa", ApiAccess.InstanceMethod, "ImportParameters", ApiRole.CurveConsumer, "ECDSA"),
        new(Bcl + "ECDiffieHellman", ApiAccess.InstanceMethod, "ImportParameters", ApiRole.CurveConsumer, "ECDH"),
        // ECParameters says nothing about the algorithm; its curve is reported where a factory or import consumes it.
        new(Bcl + "ECParameters", ApiAccess.Type, "Curve", ApiRole.CurveCarrier),
        // learn.microsoft.com: "Valid key sizes are 256, 384, and 521 bits"; ECDiffieHellmanOpenSsl(int) defaults "to the NIST
        // prime curve of the specified size". A KeySize set on the instance picks the same curve for the next key.
        new(Bcl + "ECDsaCng", ApiAccess.Constructor, null, ApiRole.CurveKeySize, "ECDSA", parameter: "keySize"),
        new(Bcl + "ECDsaOpenSsl", ApiAccess.Constructor, null, ApiRole.CurveKeySize, "ECDSA", parameter: "keySize"),
        new(Bcl + "ECDiffieHellmanCng", ApiAccess.Constructor, null, ApiRole.CurveKeySize, "ECDH", parameter: "keySize"),
        new(Bcl + "ECDiffieHellmanOpenSsl", ApiAccess.Constructor, null, ApiRole.CurveKeySize, "ECDH", parameter: "keySize"),
        new(Bcl + "ECDsa", ApiAccess.InstanceProperty, "KeySize", ApiRole.CurveKeySize, "ECDSA"),
        new(Bcl + "ECDiffieHellman", ApiAccess.InstanceProperty, "KeySize", ApiRole.CurveKeySize, "ECDH"),
        new("Org.BouncyCastle.Asn1.X9.ECNamedCurveTable", ApiAccess.StaticMethod, "GetByName", ApiRole.CurveConsumer, "ECDSA", parameter: "name"),
        new("Org.BouncyCastle.Asn1.Sec.SecNamedCurves", ApiAccess.StaticMethod, "GetByName", ApiRole.CurveConsumer, "ECDSA", parameter: "name"),
        new("Org.BouncyCastle.Crypto.EC.CustomNamedCurves", ApiAccess.StaticMethod, "GetByName", ApiRole.CurveConsumer, "ECDSA", parameter: "name"),
        new(Bcl + "ECCurve+NamedCurves", ApiAccess.StaticProperty, null, ApiRole.CurveName),
        new(Bcl + "ECCurve", ApiAccess.StaticMethod, "CreateFromFriendlyName", ApiRole.CurveName, parameter: "oidFriendlyName"),
        new(Bcl + "ECCurve", ApiAccess.StaticMethod, "CreateFromValue", ApiRole.CurveName, parameter: "oidValue"),

        // Hashes (PQC011): direct use, names, and the signature and request APIs that take a name.
        HashType(Bcl + "MD5", "MD5", 128),
        HashType(Bcl + "SHA1", "SHA-1", 160),
        HashType(Bcl + "SHA256", "SHA-2", 256),
        HashType(Bcl + "SHA384", "SHA-2", 384),
        HashType(Bcl + "SHA512", "SHA-2", 512),
        HashType(Bcl + "SHA3_256", "SHA-3", 256),
        HashType(Bcl + "SHA3_384", "SHA-3", 384),
        HashType(Bcl + "SHA3_512", "SHA-3", 512),
        HashProvider(Bcl + "MD5CryptoServiceProvider", "MD5", 128),
        HashProvider(Bcl + "SHA1CryptoServiceProvider", "SHA-1", 160),
        HashProvider(Bcl + "SHA1Managed", "SHA-1", 160),
        HashProvider(Bcl + "SHA256CryptoServiceProvider", "SHA-2", 256),
        HashProvider(Bcl + "SHA256Managed", "SHA-2", 256),
        HashProvider(Bcl + "SHA384CryptoServiceProvider", "SHA-2", 384),
        HashProvider(Bcl + "SHA384Managed", "SHA-2", 384),
        HashProvider(Bcl + "SHA512CryptoServiceProvider", "SHA-2", 512),
        HashProvider(Bcl + "SHA512Managed", "SHA-2", 512),
        HashType(Bcl + "HMACMD5", "MD5", 128),
        HashType(Bcl + "HMACSHA1", "SHA-1", 160),
        HashType(Bcl + "HMACSHA256", "SHA-2", 256),
        HashType(Bcl + "HMACSHA384", "SHA-2", 384),
        HashType(Bcl + "HMACSHA512", "SHA-2", 512),
        HashType(Bcl + "HMACSHA3_256", "SHA-3", 256),
        HashType(Bcl + "HMACSHA3_384", "SHA-3", 384),
        HashType(Bcl + "HMACSHA3_512", "SHA-3", 512),
        // The parameterless base factories create HMACSHA1.
        new(Bcl + "HMAC", ApiAccess.StaticMethod, "Create", ApiRole.DefaultHash, parameter: "algorithmName", uses: new AlgorithmUse("SHA-1", HashOutputBits: 160)),
        new(Bcl + "KeyedHashAlgorithm", ApiAccess.StaticMethod, "Create", ApiRole.DefaultHash, parameter: "algName", uses: new AlgorithmUse("SHA-1", HashOutputBits: 160)),
        HashName("MD5", "MD5", 128),
        HashName("SHA1", "SHA-1", 160),
        HashName("SHA256", "SHA-2", 256),
        HashName("SHA384", "SHA-2", 384),
        HashName("SHA512", "SHA-2", 512),
        HashName("SHA3_256", "SHA-3", 256),
        HashName("SHA3_384", "SHA-3", 384),
        HashName("SHA3_512", "SHA-3", 512),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.InstanceMethod, "SignData", ApiRole.HashConsumer),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.InstanceMethod, "SignHash", ApiRole.HashConsumer),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.InstanceMethod, "VerifyData", ApiRole.HashConsumer),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.InstanceMethod, "VerifyHash", ApiRole.HashConsumer),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.InstanceMethod, "TrySignData", ApiRole.HashConsumer),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.InstanceMethod, "TrySignHash", ApiRole.HashConsumer),
        new(Bcl + "X509Certificates.CertificateRequest", ApiAccess.Constructor, null, ApiRole.HashConsumer),
        new(Bcl + "IncrementalHash", ApiAccess.StaticMethod, "CreateHash", ApiRole.HashConsumer),
        new(Bcl + "IncrementalHash", ApiAccess.StaticMethod, "CreateHMAC", ApiRole.HashConsumer),
        // Password-based key derivation. Overloads without a hash parameter use SHA-1; .NET Framework before 4.7.2 has no others.
        new(Bcl + "Rfc2898DeriveBytes", ApiAccess.Constructor, null, ApiRole.HashConsumer),
        new(Bcl + "Rfc2898DeriveBytes", ApiAccess.StaticMethod, "Pbkdf2", ApiRole.HashConsumer),
        DefaultSha1("Rfc2898DeriveBytes", "hashAlgorithm"),
        DefaultSha1("PasswordDeriveBytes", "strHashName"),
        new(Bcl + "PasswordDeriveBytes", ApiAccess.Constructor, null, ApiRole.HashNameParameter, parameter: "strHashName"),

        // Algorithms chosen by name (PQC001, PQC011 and PQC014 for a constant name, PQC005 otherwise).
        new(Bcl + "CryptoConfig", ApiAccess.StaticMethod, "CreateFromName", ApiRole.AlgorithmNameFactory, parameter: "name"),
        new(Bcl + "AsymmetricAlgorithm", ApiAccess.StaticMethod, "Create", ApiRole.AlgorithmNameFactory, parameter: "algName"),
        new(Bcl + "SymmetricAlgorithm", ApiAccess.StaticMethod, "Create", ApiRole.AlgorithmNameFactory, parameter: "algName"),
        new(Bcl + "HashAlgorithm", ApiAccess.StaticMethod, "Create", ApiRole.AlgorithmNameFactory, parameter: "hashName"),
        new(Bcl + "HMAC", ApiAccess.StaticMethod, "Create", ApiRole.AlgorithmNameFactory, parameter: "algorithmName"),
        new(Bcl + "KeyedHashAlgorithm", ApiAccess.StaticMethod, "Create", ApiRole.AlgorithmNameFactory, parameter: "algName"),
        new(Bcl + "HashAlgorithmName", ApiAccess.Constructor, null, ApiRole.HashNameWrapper, parameter: "name"),
        new(Bcl + "CryptoConfig", ApiAccess.StaticMethod, "MapNameToOID", ApiRole.HashNameWrapper, parameter: "name"),
        // The CSP overloads that predate HashAlgorithmName: halg is a name, a Type or a hash instance; str is a name or an OID.
        HashNameParameter("RSACryptoServiceProvider", "SignData", "halg"),
        HashNameParameter("RSACryptoServiceProvider", "VerifyData", "halg"),
        HashNameParameter("RSACryptoServiceProvider", "SignHash", "str"),
        HashNameParameter("RSACryptoServiceProvider", "VerifyHash", "str"),
        HashNameParameter("DSACryptoServiceProvider", "SignHash", "str"),
        HashNameParameter("DSACryptoServiceProvider", "VerifyHash", "str"),
        // Hashes the password itself, so the format is a direct hash use.
        new("System.Web.Security.FormsAuthentication", ApiAccess.StaticMethod, "HashPasswordForStoringInConfigFile", ApiRole.HashNameParameter, parameter: "passwordFormat"),

        // XML Signature and XML Encryption select algorithms by URI (PQC001, PQC011, PQC013, PQC014 and PQC022).
        new(Bcl + "Xml.EncryptedXml", ApiAccess.Field, null, ApiRole.AlgorithmConstant, names: XmlAlgorithmTable.Instance),
        new(Bcl + "Xml.SignedXml", ApiAccess.Field, null, ApiRole.AlgorithmConstant, names: XmlAlgorithmTable.Instance),
        new(Bcl + "Xml.EncryptionMethod", ApiAccess.Constructor, null, ApiRole.AlgorithmSelector, parameter: "algorithm", names: XmlAlgorithmTable.Instance),
        new(Bcl + "Xml.EncryptionMethod", ApiAccess.InstanceProperty, "KeyAlgorithm", ApiRole.AlgorithmSelector, names: XmlAlgorithmTable.Instance),
        new(Bcl + "Xml.SignedInfo", ApiAccess.InstanceProperty, "SignatureMethod", ApiRole.AlgorithmSelector, names: XmlAlgorithmTable.Instance),
        new(Bcl + "Xml.Reference", ApiAccess.InstanceProperty, "DigestMethod", ApiRole.AlgorithmSelector, names: XmlAlgorithmTable.Instance),

        // The two SecurityAlgorithms classes: Windows Identity Foundation (XML URIs) and Microsoft.IdentityModel.Tokens (URIs and JWT names).
        new(WifTokens + "SecurityAlgorithms", ApiAccess.Field, null, ApiRole.AlgorithmConstant, names: XmlAlgorithmTable.Instance),
        Selector(WifTokens + "SigningCredentials", "signatureAlgorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "SigningCredentials", "digestAlgorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "X509SigningCredentials", "signatureAlgorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "X509SigningCredentials", "digestAlgorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "EncryptingCredentials", "algorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "X509EncryptingCredentials", "keyWrappingAlgorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "EncryptedKeyEncryptingCredentials", "keyWrappingAlgorithm", XmlAlgorithmTable.Instance),
        Selector(WifTokens + "EncryptedKeyEncryptingCredentials", "encryptionAlgorithm", XmlAlgorithmTable.Instance),
        new(MsTokens + "SecurityAlgorithms", ApiAccess.Field, null, ApiRole.AlgorithmConstant, names: JoseAlgorithmTable.Instance),
        Selector(MsTokens + "SigningCredentials", "algorithm", JoseAlgorithmTable.Instance),
        Selector(MsTokens + "SigningCredentials", "digest", JoseAlgorithmTable.Instance),
        Selector(MsTokens + "X509SigningCredentials", "algorithm", JoseAlgorithmTable.Instance),
        Selector(MsTokens + "EncryptingCredentials", "alg", JoseAlgorithmTable.Instance),
        Selector(MsTokens + "EncryptingCredentials", "enc", JoseAlgorithmTable.Instance),
        Selector(MsTokens + "X509EncryptingCredentials", "keyWrapAlgorithm", JoseAlgorithmTable.Instance),
        Selector(MsTokens + "X509EncryptingCredentials", "dataEncryptionAlgorithm", JoseAlgorithmTable.Instance),

        // Credentials created without an algorithm name. Windows Identity Foundation takes the Default* constants of its SecurityAlgorithms.
        // Its default digest is SHA-256 too, which the signature already states. EncryptedKeyEncryptingCredentials encrypts data with
        // AES-256; its overloads with an encryptionAlgorithm get the key wrap from the caller.
        Default(WifTokens + "X509SigningCredentials", "signatureAlgorithm", XmlAlgorithmTable.Instance, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"),
        Default(WifTokens + "X509EncryptingCredentials", "keyWrappingAlgorithm", XmlAlgorithmTable.Instance, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"),
        Default(WifTokens + "EncryptedKeyEncryptingCredentials", "encryptionAlgorithm", XmlAlgorithmTable.Instance, "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"),
        Default(WifTokens + "EncryptedKeyEncryptingCredentials", "encryptionAlgorithm", XmlAlgorithmTable.Instance, "http://www.w3.org/2001/04/xmlenc#aes256-cbc"),
        Default(MsTokens + "X509SigningCredentials", "algorithm", JoseAlgorithmTable.Instance, "RS256"),
        Default(MsTokens + "X509EncryptingCredentials", "keyWrapAlgorithm", JoseAlgorithmTable.Instance, "RSA-OAEP"),
        Default(MsTokens + "X509EncryptingCredentials", "dataEncryptionAlgorithm", JoseAlgorithmTable.Instance, "A128CBC-HS256"),

        // WCF algorithm suites: each property fixes a key transport, a digest and a cipher (PQC001, PQC011, PQC013, PQC014 and PQC022).
        new("System.ServiceModel.Security.SecurityAlgorithmSuite", ApiAccess.StaticProperty, null, ApiRole.AlgorithmSuite, names: WcfAlgorithmSuiteTable.Instance),

        // Certificates (PQC002). Derived key types (RSACng) match through their base type.
        new(Bcl + "X509Certificates.CertificateRequest", ApiAccess.Constructor, null, ApiRole.CertificateRequest),
        new(Bcl + "RSA", ApiAccess.Type, null, ApiRole.CertificateKey, "RSA"),
        new(Bcl + "ECDsa", ApiAccess.Type, null, ApiRole.CertificateKey, "ECDSA"),

        // Bouncy Castle algorithms chosen by name, each factory with its own names. The DerObjectIdentifier overloads name their
        // parameter differently, so only the string name matches.
        BcName("SignerUtilities", "GetSigner", BouncyCastleNameTable.Signers),
        BcName("SignerUtilities", "InitSigner", BouncyCastleNameTable.Signers),
        BcName("DigestUtilities", "GetDigest", BouncyCastleNameTable.Digests),
        BcName("DigestUtilities", "CalculateDigest", BouncyCastleNameTable.Digests),
        BcName("CipherUtilities", "GetCipher", BouncyCastleNameTable.Ciphers),
        BcName("WrapperUtilities", "GetWrapper", BouncyCastleNameTable.Wrappers),
        // A generator named "AES" makes 192-bit keys (GeneratorUtilities.DefaultKeySizes).
        BcName("GeneratorUtilities", "GetKeyGenerator", BouncyCastleNameTable.KeyGenerators, defaultBits: 192),
        BcName("GeneratorUtilities", "GetKeyPairGenerator", BouncyCastleNameTable.KeyPairGenerators),
        BcName("AgreementUtilities", "GetBasicAgreement", BouncyCastleNameTable.Agreements),

        // Protocol versions below TLS 1.3 (PQC004). The SSL rows compare as "1.0" because the classifier orders versions
        // numerically and "3.0" would rank above TLS 1.3; the label is what the user sees. SslProtocols.Default is
        // Ssl3 | Tls (240); None is the OS default and has no row.
        Protocol(SslProtocols, "Ssl2", "1.0", "SSL 2.0"),
        Protocol(SslProtocols, "Ssl3", "1.0", "SSL 3.0"),
        Protocol(SslProtocols, "Tls", "1.0", "TLS 1.0"),
        Protocol(SslProtocols, "Tls11", "1.1", "TLS 1.1"),
        Protocol(SslProtocols, "Tls12", "1.2", "TLS 1.2"),
        Protocol(SslProtocols, "Default", "1.0", "SSL 3.0 | TLS 1.0"),
        Protocol(SecurityProtocolType, "Ssl3", "1.0", "SSL 3.0"),
        Protocol(SecurityProtocolType, "Tls", "1.0", "TLS 1.0"),
        Protocol(SecurityProtocolType, "Tls11", "1.1", "TLS 1.1"),
        Protocol(SecurityProtocolType, "Tls12", "1.2", "TLS 1.2"),

        // Post-quantum parameter sets (PQC020 data, PQC021), named as in FIPS 203, 204 and 205.
        Set("MLDsaAlgorithm", "MLDsa44", "ML-DSA", "ML-DSA-44"),
        Set("MLDsaAlgorithm", "MLDsa65", "ML-DSA", "ML-DSA-65"),
        Set("MLDsaAlgorithm", "MLDsa87", "ML-DSA", "ML-DSA-87"),
        Set("MLKemAlgorithm", "MLKem512", "ML-KEM", "ML-KEM-512"),
        Set("MLKemAlgorithm", "MLKem768", "ML-KEM", "ML-KEM-768"),
        Set("MLKemAlgorithm", "MLKem1024", "ML-KEM", "ML-KEM-1024"),
        Set("SlhDsaAlgorithm", "SlhDsaSha2_128s", "SLH-DSA", "SLH-DSA-SHA2-128s"),
        Set("SlhDsaAlgorithm", "SlhDsaSha2_128f", "SLH-DSA", "SLH-DSA-SHA2-128f"),
        Set("SlhDsaAlgorithm", "SlhDsaSha2_192s", "SLH-DSA", "SLH-DSA-SHA2-192s"),
        Set("SlhDsaAlgorithm", "SlhDsaSha2_192f", "SLH-DSA", "SLH-DSA-SHA2-192f"),
        Set("SlhDsaAlgorithm", "SlhDsaSha2_256s", "SLH-DSA", "SLH-DSA-SHA2-256s"),
        Set("SlhDsaAlgorithm", "SlhDsaSha2_256f", "SLH-DSA", "SLH-DSA-SHA2-256f"),
        Set("SlhDsaAlgorithm", "SlhDsaShake128s", "SLH-DSA", "SLH-DSA-SHAKE-128s"),
        Set("SlhDsaAlgorithm", "SlhDsaShake128f", "SLH-DSA", "SLH-DSA-SHAKE-128f"),
        Set("SlhDsaAlgorithm", "SlhDsaShake192s", "SLH-DSA", "SLH-DSA-SHAKE-192s"),
        Set("SlhDsaAlgorithm", "SlhDsaShake192f", "SLH-DSA", "SLH-DSA-SHAKE-192f"),
        Set("SlhDsaAlgorithm", "SlhDsaShake256s", "SLH-DSA", "SLH-DSA-SHAKE-256s"),
        Set("SlhDsaAlgorithm", "SlhDsaShake256f", "SLH-DSA", "SLH-DSA-SHAKE-256f"),

        // Composite ML-DSA (.NET 10 CompositeMLDsaAlgorithm): one use per component, so each rule sees its own part.
        Composite("MLDsa44WithRSA2048Pss", "ML-DSA-44", "RSA2048-PSS", Rsa(2048)),
        Composite("MLDsa44WithRSA2048Pkcs15", "ML-DSA-44", "RSA2048-PKCS15", Rsa(2048)),
        Composite("MLDsa44WithEd25519", "ML-DSA-44", "Ed25519", EdDsa),
        Composite("MLDsa44WithECDsaP256", "ML-DSA-44", "ECDSA-P256", Ecdsa("P-256")),
        Composite("MLDsa65WithRSA3072Pss", "ML-DSA-65", "RSA3072-PSS", Rsa(3072)),
        Composite("MLDsa65WithRSA3072Pkcs15", "ML-DSA-65", "RSA3072-PKCS15", Rsa(3072)),
        Composite("MLDsa65WithRSA4096Pss", "ML-DSA-65", "RSA4096-PSS", Rsa(4096)),
        Composite("MLDsa65WithRSA4096Pkcs15", "ML-DSA-65", "RSA4096-PKCS15", Rsa(4096)),
        Composite("MLDsa65WithECDsaP256", "ML-DSA-65", "ECDSA-P256", Ecdsa("P-256")),
        Composite("MLDsa65WithECDsaP384", "ML-DSA-65", "ECDSA-P384", Ecdsa("P-384")),
        Composite("MLDsa65WithECDsaBrainpoolP256r1", "ML-DSA-65", "ECDSA-brainpoolP256r1", Ecdsa("brainpoolP256r1")),
        Composite("MLDsa65WithEd25519", "ML-DSA-65", "Ed25519", EdDsa),
        Composite("MLDsa87WithECDsaP384", "ML-DSA-87", "ECDSA-P384", Ecdsa("P-384")),
        Composite("MLDsa87WithECDsaBrainpoolP384r1", "ML-DSA-87", "ECDSA-brainpoolP384r1", Ecdsa("brainpoolP384r1")),
        Composite("MLDsa87WithEd448", "ML-DSA-87", "Ed448", EdDsa),
        Composite("MLDsa87WithRSA3072Pss", "ML-DSA-87", "RSA3072-PSS", Rsa(3072)),
        Composite("MLDsa87WithRSA4096Pss", "ML-DSA-87", "RSA4096-PSS", Rsa(4096)),
        Composite("MLDsa87WithECDsaP521", "ML-DSA-87", "ECDSA-P521", Ecdsa("P-521")),
    };

    private static ApiRow Create(string type, string algorithm, int? defaultBits = null, FrameworkDefault? frameworkDefault = null) =>
        new(type, ApiAccess.StaticMethod, "Create", ApiRole.KeyFactory, algorithm, defaultKeySizeBits: defaultBits, frameworkDefault: frameworkDefault);

    // Object members and disposal do no pairing work.
    private static ApiRow Pairing(string typeOrNamespace) =>
        new(typeOrNamespace, ApiAccess.Library, null, ApiRole.LibraryUse, "Pairing", except: new[] { "Dispose", "Equals", "GetHashCode", "ToString" });

    private static ApiRow Selector(string type, string parameter, IAlgorithmNameTable names) =>
        new(type, ApiAccess.Constructor, null, ApiRole.AlgorithmSelector, parameter: parameter, names: names);

    private static ApiRow Default(string type, string parameter, IAlgorithmNameTable names, string name) =>
        new(type, ApiAccess.Constructor, null, ApiRole.DefaultAlgorithm, parameter: parameter, uses: names.Find(name).ToArray());

    private static ApiRow Constructor(string type, string algorithm, int? defaultBits = null) =>
        new(type, ApiAccess.Constructor, null, ApiRole.KeyFactory, algorithm, defaultKeySizeBits: defaultBits);

    private static ApiRow Factory(string type, string algorithm, params string[] except) =>
        new(type, ApiAccess.Factory, null, ApiRole.KeyFactory, algorithm, except: except);

    private static ApiRow HashType(string type, string algorithm, int bits) =>
        new(type, ApiAccess.Factory, null, ApiRole.HashFactory, uses: new AlgorithmUse(algorithm, HashOutputBits: bits));

    private static ApiRow HashProvider(string type, string algorithm, int bits) =>
        new(type, ApiAccess.Constructor, null, ApiRole.HashFactory, uses: new AlgorithmUse(algorithm, HashOutputBits: bits));

    private static ApiRow HashName(string property, string algorithm, int bits) =>
        new(Bcl + "HashAlgorithmName", ApiAccess.StaticProperty, property, ApiRole.HashName, uses: new AlgorithmUse(algorithm, HashOutputBits: bits));

    private static ApiRow DefaultSha1(string type, string hashParameter) =>
        new(Bcl + type, ApiAccess.Constructor, null, ApiRole.DefaultHash, parameter: hashParameter, uses: new AlgorithmUse("SHA-1", HashOutputBits: 160));

    private static ApiRow HashNameParameter(string type, string method, string parameter) =>
        new(Bcl + type, ApiAccess.InstanceMethod, method, ApiRole.HashNameParameter, parameter: parameter);

    private static ApiRow BcName(string type, string method, IAlgorithmNameTable names, int? defaultBits = null) =>
        new(BcSecurity + type, ApiAccess.StaticMethod, method, ApiRole.AlgorithmNameFactory, parameter: "algorithm", defaultKeySizeBits: defaultBits, names: names);

    private static ApiRow AesEngine(string type) =>
        new(BcEngines + type, ApiAccess.Constructor, null, ApiRole.CipherEngine, "AES");

    private static ApiRow Protocol(string type, string field, string version, string label) =>
        new(type, ApiAccess.Field, field, ApiRole.ProtocolVersion, "TLS", label: label, uses: new AlgorithmUse("TLS", ProtocolVersion: version));

    private static AlgorithmUse Rsa(int bits) => new("RSA", KeySizeBits: bits);

    private static AlgorithmUse Ecdsa(string curve) => new("ECDSA", Curve: curve);

    // The label names both parts for the CBOM; the ML-DSA part comes first so factories match it by algorithm.
    private static ApiRow Composite(string property, string mlDsaSet, string classical, AlgorithmUse classicalUse) =>
        new(
            Bcl + "CompositeMLDsaAlgorithm",
            ApiAccess.StaticProperty,
            property,
            ApiRole.ParameterSet,
            "ML-DSA",
            label: $"{mlDsaSet}+{classical}",
            uses: new[] { new AlgorithmUse("ML-DSA", ParameterSet: mlDsaSet), classicalUse });

    private static ApiRow Set(string type, string property, string algorithm, string set) =>
        new(Bcl + type, ApiAccess.StaticProperty, property, ApiRole.ParameterSet, algorithm, label: set, uses: new AlgorithmUse(algorithm, ParameterSet: set));
}
