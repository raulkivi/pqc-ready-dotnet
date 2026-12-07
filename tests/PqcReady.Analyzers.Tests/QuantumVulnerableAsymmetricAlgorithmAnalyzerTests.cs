using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class QuantumVulnerableAsymmetricAlgorithmAnalyzerTests
{
    // The full text is pinned here because the descriptor formats only "{0}"; the README quotes these lines.
    internal static string Text(string algorithm) => algorithm == "DSA"
        ? "'DSA' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; listed in NSA PP-26-4956 action 1)"
        : $"'{algorithm}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)";

    private static Task VerifyUseAsync(string usings, string expression, string algorithm, Microsoft.CodeAnalysis.Testing.ReferenceAssemblies references) =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            $$"""
            {{usings}}
            class C { void M() { var r = {|#0:{{expression}}|}; } }
            """,
            references,
            Warning(DiagnosticIds.PQC001, Text(algorithm)).WithLocation(0));

    public static TheoryData<string> RsaApis() => new()
    {
        "RSA.Create()", "RSA.Create(2048)", "RSA.Create(3072)",
        "new RSACryptoServiceProvider()", "new RSACng()", "new RSAOpenSsl()",
    };

    public static TheoryData<string> DsaApis() => new()
    {
        "DSA.Create()", "new DSACryptoServiceProvider()", "new DSACng()", "new DSAOpenSsl()",
    };

    public static TheoryData<string> EcdsaApis() => new()
    {
        "ECDsa.Create()", "new ECDsaCng()", "new ECDsaOpenSsl()",
    };

    public static TheoryData<string> EcdhApis() => new()
    {
        "ECDiffieHellman.Create()", "new ECDiffieHellmanCng()", "new ECDiffieHellmanOpenSsl()",
    };

    [Theory, MemberData(nameof(RsaApis))]
    public Task BclRsa_Reports(string expression) =>
        VerifyUseAsync("using System.Security.Cryptography;", expression, "RSA", Net80);

    [Theory, MemberData(nameof(DsaApis))]
    public Task BclDsa_Reports(string expression) =>
        VerifyUseAsync("using System.Security.Cryptography;", expression, "DSA", Net80);

    [Theory, MemberData(nameof(EcdsaApis))]
    public Task BclEcdsa_Reports(string expression) =>
        VerifyUseAsync("using System.Security.Cryptography;", expression, "ECDSA", Net80);

    [Theory, MemberData(nameof(EcdhApis))]
    public Task BclEcdh_Reports(string expression) =>
        VerifyUseAsync("using System.Security.Cryptography;", expression, "ECDH", Net80);

    public static TheoryData<string, string> BouncyCastleApis() => new()
    {
        { "new RsaKeyPairGenerator()", "RSA" },
        { "new DsaKeyPairGenerator()", "DSA" },
        { "new ECKeyPairGenerator()", "ECDSA" },
        { "new DHKeyPairGenerator()", "DH" },
        { "new DHBasicKeyPairGenerator()", "DH" },
        { "new RsaEngine()", "RSA" },
        { "new RsaBlindedEngine()", "RSA" },
        { "new ECDsaSigner()", "ECDSA" },
        { "new DsaSigner()", "DSA" },
        { "new RsaDigestSigner(null)", "RSA" },
        { "new ECDHBasicAgreement()", "ECDH" },
        { "new ECDHCBasicAgreement()", "ECDH" },
        { "new ECMqvBasicAgreement()", "ECDH" },
        { "new DHBasicAgreement()", "DH" },
    };

    [Theory, MemberData(nameof(BouncyCastleApis))]
    public Task BouncyCastle_Reports(string expression, string algorithm) =>
        VerifyUseAsync(
            """
            using Org.BouncyCastle.Crypto.Agreement;
            using Org.BouncyCastle.Crypto.Engines;
            using Org.BouncyCastle.Crypto.Generators;
            using Org.BouncyCastle.Crypto.Signers;
            """,
            expression,
            algorithm,
            BouncyCastle);

    [Fact]
    public Task AesCreate_ReportsNothing() => VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
        """
        using System.Security.Cryptography;
        class C { void M() { var a = Aes.Create(); } }
        """);

    [Fact]
    public Task UserDefinedRsa_ReportsNothing() => VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
        """
        namespace Other { public class RSA { public static RSA Create() => new RSA(); } }
        class C { void M() { var r = Other.RSA.Create(); } }
        """);

    [Fact]
    public Task SuppressedMethod_ReportsNothing() => VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
        """
        using System.Security.Cryptography;
        class C
        {
            [System.Diagnostics.CodeAnalysis.SuppressMessage("PqcReady", "PQC001")]
            void M() { var r = RSA.Create(); }
        }
        """);

    [Fact]
    public Task EdDsaApi_IsLeftToPqc003() => VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
        """
        using Org.BouncyCastle.Crypto.Signers;
        class C { void M() { var s = new Ed25519Signer(); } }
        """,
        BouncyCastle);
}
