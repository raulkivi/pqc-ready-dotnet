using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>A constant Bouncy Castle algorithm name gives the findings, with the same text, that the typed API for that algorithm gives.</summary>
public class BouncyCastleNameResolutionTests
{
    private static Task Verify<TAnalyzer>(string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyAsync<TAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            using Org.BouncyCastle.Security;
            class C { const string Signer = "SHA256withRSA"; void M(byte[] data) { {{statement}} } }
            """,
            BouncyCastle,
            expected);

    private static DiagnosticResult Vulnerable(string algorithm) =>
        Warning(DiagnosticIds.PQC001, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text(algorithm)).WithLocation(0);

    private static DiagnosticResult Hash(string algorithm, int bits) =>
        Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0);

    private static DiagnosticResult Sha3() =>
        Hidden(DiagnosticIds.PQC011, "'SHA-3' is not listed in CNSA 2.0 (SHA-384 and SHA-512 from FIPS 180-4 are)").WithLocation(0);

    private static DiagnosticResult EdDsa() =>
        Warning(DiagnosticIds.PQC003, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text("EdDSA")).WithLocation(0);

    [Theory]
    [InlineData("SHA256withRSA", "RSA")]
    [InlineData("SHA-256withRSA", "RSA")]
    [InlineData("sha256WITHrsa", "RSA")]
    [InlineData("SHA256withRSAEncryption", "RSA")]
    [InlineData("SHA256withRSA/PSS", "RSA")]
    [InlineData("SHA256withRSAandMGF1", "RSA")]
    [InlineData("SHA384withRSA", "RSA")]
    [InlineData("SHA256withRSA/X9.31", "RSA")]
    [InlineData("1.2.840.113549.1.1.11", "RSA")]
    [InlineData("NONEwithRSA", "RSA")]
    [InlineData("RSA", "RSA")]
    [InlineData("MD2withRSA", "RSA")]
    [InlineData("SHA1withDSA", "DSA")]
    [InlineData("DSA", "DSA")]
    [InlineData("1.2.840.10040.4.3", "DSA")]
    [InlineData("SHA-256withECDSA", "ECDSA")]
    [InlineData("SHA256/ECDSA", "ECDSA")]
    [InlineData("ECDSAwithSHA256", "ECDSA")]
    [InlineData("SHA256withPLAIN-ECDSA", "ECDSA")]
    [InlineData("SHA256withCVC-ECDSA", "ECDSA")]
    [InlineData("RIPEMD160withECDSA", "ECDSA")]
    [InlineData("1.2.840.10045.4.3.2", "ECDSA")]
    public Task SignerName_ReportsTheSignatureAlgorithm(string name, string algorithm) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var s = {{|#0:SignerUtilities.GetSigner(\"{name}\")|}};", Vulnerable(algorithm));

    [Theory]
    [InlineData("SHA256withRSA", "SHA-2", 256)]
    [InlineData("SHA-256withRSA", "SHA-2", 256)]
    [InlineData("sha-256WithEcdsa", "SHA-2", 256)]
    [InlineData("SHA224withECDSA", "SHA-2", 224)]
    [InlineData("SHA512(256)withRSA", "SHA-2", 256)]
    [InlineData("SHA1withDSA", "SHA-1", 160)]
    [InlineData("DSA", "SHA-1", 160)]
    [InlineData("ECDSA", "SHA-1", 160)]
    [InlineData("PSSwithRSA", "SHA-1", 160)]
    [InlineData("MD5withRSA", "MD5", 128)]
    [InlineData("1.2.840.113549.1.1.11", "SHA-2", 256)]
    [InlineData("1.2.840.113549.1.1.5", "SHA-1", 160)]
    public Task SignerName_ReportsTheDigest(string name, string algorithm, int bits) =>
        Verify<HashStrengthAnalyzer>($"var s = {{|#0:SignerUtilities.GetSigner(\"{name}\")|}};", Hash(algorithm, bits));

    [Fact]
    public Task Sha3SignerName_ReportsSha3() =>
        Verify<HashStrengthAnalyzer>("var s = {|#0:SignerUtilities.GetSigner(\"SHA3-256withRSA\")|};", Sha3());

    [Theory]
    [InlineData("SHA384withRSA")]
    [InlineData("SHA-512withECDSA")]
    [InlineData("NONEwithRSA")]
    [InlineData("MD2withRSA")]
    [InlineData("RIPEMD160withECDSA")]
    [InlineData("Ed25519")]
    public Task SignerNameWithoutAWeakDigest_ReportsNoDigest(string name) =>
        Verify<HashStrengthAnalyzer>($"var s = SignerUtilities.GetSigner(\"{name}\");");

    [Fact]
    public async Task CompositeSignerName_GivesTheSignatureAndTheDigestFinding()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync(
            "using Org.BouncyCastle.Security;\nclass C { void M() { var s = SignerUtilities.GetSigner(\"SHA256withRSA\"); } }",
            BouncyCastle,
            new QuantumVulnerableAsymmetricAlgorithmAnalyzer(),
            new HashStrengthAnalyzer());

        Assert.Equal(
            new[] { $"{RuleIds.PQC001} RSA", $"{RuleIds.PQC011} SHA-2" },
            diagnostics.Select(d => $"{d.Id} {d.Properties[DiagnosticProperties.Algorithm]}").Order().ToArray());
        Assert.Single(diagnostics.Select(d => d.Location.SourceSpan).Distinct());
    }

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("ed25519")]
    [InlineData("Ed25519ph")]
    [InlineData("Ed448")]
    [InlineData("1.3.101.112")]
    public Task EdDsaSignerName_ReportsPqc003(string name) =>
        Verify<EdDsaAnalyzer>($"var s = {{|#0:SignerUtilities.GetSigner(\"{name}\")|}};", EdDsa());

    [Fact]
    public Task EdDsaSignerName_IsLeftToPqc003() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var s = SignerUtilities.GetSigner(\"Ed25519\");");

    [Fact]
    public Task InitSigner_ResolvesTheName() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var s = {|#0:SignerUtilities.InitSigner(\"SHA256withECDSA\", true, null, null)|};", Vulnerable("ECDSA"));

    [Fact]
    public Task ConstFieldName_Resolves() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var s = {|#0:SignerUtilities.GetSigner(Signer)|};", Vulnerable("RSA"));

    [Theory]
    [InlineData("SHA256", "SHA-2", 256)]
    [InlineData("SHA-256", "SHA-2", 256)]
    [InlineData("sha-256", "SHA-2", 256)]
    [InlineData("SHA_256", "SHA-2", 256)]
    [InlineData("2.16.840.1.101.3.4.2.1", "SHA-2", 256)]
    [InlineData("SHA224", "SHA-2", 224)]
    [InlineData("SHA-512/256", "SHA-2", 256)]
    [InlineData("SHA512(224)", "SHA-2", 224)]
    [InlineData("SHA1", "SHA-1", 160)]
    [InlineData("SHA-1", "SHA-1", 160)]
    [InlineData("1.3.14.3.2.26", "SHA-1", 160)]
    [InlineData("MD5", "MD5", 128)]
    public Task DigestName_Reports(string name, string algorithm, int bits) =>
        Verify<HashStrengthAnalyzer>($"var d = {{|#0:DigestUtilities.GetDigest(\"{name}\")|}};", Hash(algorithm, bits));

    [Fact]
    public Task CalculateDigest_ResolvesTheName() =>
        Verify<HashStrengthAnalyzer>("var d = {|#0:DigestUtilities.CalculateDigest(\"SHA-1\", data)|};", Hash("SHA-1", 160));

    [Theory]
    [InlineData("SHA3-256")]
    [InlineData("SHA3_512")]
    [InlineData("2.16.840.1.101.3.4.2.9")]
    public Task Sha3DigestName_ReportsSha3(string name) =>
        Verify<HashStrengthAnalyzer>($"var d = {{|#0:DigestUtilities.GetDigest(\"{name}\")|}};", Sha3());

    [Theory]
    [InlineData("SHA384")]
    [InlineData("SHA-512")]
    [InlineData("2.16.840.1.101.3.4.2.3")]
    [InlineData("RIPEMD160")]
    [InlineData("SHAKE256")]
    public Task StrongOrUnclassifiedDigestName_ReportsNothing(string name) =>
        Verify<HashStrengthAnalyzer>($"var d = DigestUtilities.GetDigest(\"{name}\");");

    [Theory]
    [InlineData("RSA")]
    [InlineData("RSA/ECB/PKCS1Padding")]
    [InlineData("RSA//OAEPPadding")]
    [InlineData("rsa/none/oaepwithsha256andmgf1padding")]
    [InlineData("1.2.840.113549.1.1.7")]
    public Task RsaCipherName_Reports(string name) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var c = {{|#0:CipherUtilities.GetCipher(\"{name}\")|}};", Vulnerable("RSA"));

    [Theory]
    [InlineData("AES/CBC/PKCS7Padding")]
    [InlineData("ElGamal/NONE/PKCS1Padding")]
    [InlineData("2.16.840.1.101.3.4.1.42")]
    public Task OtherCipherName_ReportsNothing(string name) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var c = CipherUtilities.GetCipher(\"{name}\");");

    [Fact]
    public Task OaepDigestInCipherName_IsNotAHashFinding() =>
        Verify<HashStrengthAnalyzer>("var c = CipherUtilities.GetCipher(\"RSA/NONE/OAEPWithSHA1AndMGF1Padding\");");

    [Theory]
    [InlineData("RSA", "RSA")]
    [InlineData("rsa", "RSA")]
    [InlineData("RSASSA-PSS", "RSA")]
    [InlineData("1.2.840.113549.1.1.1", "RSA")]
    [InlineData("DSA", "DSA")]
    [InlineData("DH", "DH")]
    [InlineData("DiffieHellman", "DH")]
    [InlineData("EC", "ECDSA")]
    [InlineData("ECDSA", "ECDSA")]
    [InlineData("ECDH", "ECDH")]
    [InlineData("ECMQV", "ECDH")]
    [InlineData("1.3.132.1.11.1", "ECDH")]
    public Task KeyPairGeneratorName_Reports(string name, string algorithm) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var g = {{|#0:GeneratorUtilities.GetKeyPairGenerator(\"{name}\")|}};", Vulnerable(algorithm));

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    [InlineData("1.3.101.113")]
    public Task EdDsaKeyPairGeneratorName_ReportsPqc003(string name) =>
        Verify<EdDsaAnalyzer>($"var g = {{|#0:GeneratorUtilities.GetKeyPairGenerator(\"{name}\")|}};", EdDsa());

    [Fact]
    public Task KeyPairGeneratorName_IsNotAPqc010Finding() =>
        Verify<RsaKeySizeAnalyzer>("var g = GeneratorUtilities.GetKeyPairGenerator(\"RSA\");");

    [Theory]
    [InlineData("DH", "DH")]
    [InlineData("DiffieHellman", "DH")]
    [InlineData("ECDH", "ECDH")]
    [InlineData("ecdh", "ECDH")]
    [InlineData("ECDHC", "ECDH")]
    [InlineData("ECCDH", "ECDH")]
    [InlineData("ECMQV", "ECDH")]
    public Task AgreementName_Reports(string name, string algorithm) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var a = {{|#0:AgreementUtilities.GetBasicAgreement(\"{name}\")|}};", Vulnerable(algorithm));

    [Theory]
    [InlineData("SignerUtilities.GetSigner(\"NoSuchAlgorithm\")")]
    [InlineData("SignerUtilities.GetSigner(\"SHA256withECNR\")")]
    [InlineData("SignerUtilities.GetSigner(\"GOST3411withGOST3410\")")]
    [InlineData("DigestUtilities.GetDigest(\"RIPEMD160\")")]
    [InlineData("GeneratorUtilities.GetKeyPairGenerator(\"X25519\")")]
    [InlineData("GeneratorUtilities.GetKeyPairGenerator(\"ElGamal\")")]
    [InlineData("GeneratorUtilities.GetKeyPairGenerator(\"ECIES\")")]
    [InlineData("AgreementUtilities.GetBasicAgreement(\"X25519\")")]
    [InlineData("SignerUtilities.GetSigner((string)null)")]
    public Task UnknownConstantName_ReportsNothing(string call)
    {
        var statement = $"var r = {call};";
        return Task.WhenAll(
            Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement),
            Verify<HashStrengthAnalyzer>(statement),
            Verify<EdDsaAnalyzer>(statement),
            Verify<RuntimeAlgorithmNameAnalyzer>(statement));
    }

    // Each factory reads only its own library's names: these resolve in one library and are unknown to the other.
    [Theory]
    [InlineData("CryptoConfig.CreateFromName(\"SHA256withRSA\")")]
    [InlineData("CryptoConfig.CreateFromName(\"EC\")")]
    [InlineData("CryptoConfig.CreateFromName(\"DH\")")]
    [InlineData("AsymmetricAlgorithm.Create(\"1.2.840.10045.4.3.2\")")]
    [InlineData("HashAlgorithm.Create(\"SHA224\")")]
    [InlineData("HashAlgorithm.Create(\"SHA_256\")")]
    [InlineData("HashAlgorithm.Create(\"SHA3-256\")")]
    [InlineData("SignerUtilities.GetSigner(\"ECDsaCng\")")]
    [InlineData("SignerUtilities.GetSigner(\"System.Security.Cryptography.RSA\")")]
    [InlineData("DigestUtilities.GetDigest(\"SHA\")")]
    [InlineData("DigestUtilities.GetDigest(\"System.Security.Cryptography.SHA256\")")]
    [InlineData("CipherUtilities.GetCipher(\"System.Security.Cryptography.RSA\")")]
    [InlineData("GeneratorUtilities.GetKeyPairGenerator(\"ECDiffieHellman\")")]
    [InlineData("AgreementUtilities.GetBasicAgreement(\"ECDiffieHellman\")")]
    public Task NameOfTheOtherLibrary_ReportsNothing(string call)
    {
        var statement = $"var r = {call};";
        return Task.WhenAll(
            Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement),
            Verify<HashStrengthAnalyzer>(statement));
    }
}
