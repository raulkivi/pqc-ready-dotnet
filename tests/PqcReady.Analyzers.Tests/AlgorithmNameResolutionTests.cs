using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>A constant algorithm name gives the same finding, with the same text, as the typed API for that algorithm.</summary>
public class AlgorithmNameResolutionTests
{
    private const string Usings = "#pragma warning disable SYSLIB0021\nusing System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n";

    private static Task Verify<TAnalyzer>(string body, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyAsync<TAnalyzer>(
            Usings + "class C { const string Rsa = \"RSA\"; void M(RSA rsa, byte[] data) { " + body + " } }",
            expected);

    private static DiagnosticResult Vulnerable(string algorithm) =>
        Warning(DiagnosticIds.PQC001, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text(algorithm)).WithLocation(0);

    private static DiagnosticResult Hash(string algorithm, int bits, int location = 0) =>
        Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(location);

    [Theory]
    [InlineData("RSA")]
    [InlineData("System.Security.Cryptography.RSA")]
    [InlineData("System.Security.Cryptography.AsymmetricAlgorithm")]
    [InlineData("1.2.840.113549.1.1.1")]
    [InlineData("rsa")]
    public Task CryptoConfigRsaName_Reports(string name) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var r = {{|#0:CryptoConfig.CreateFromName(\"{name}\")|}};", Vulnerable("RSA"));

    [Theory]
    [InlineData("DSA", "DSA")]
    [InlineData("System.Security.Cryptography.DSA", "DSA")]
    [InlineData("ECDsa", "ECDSA")]
    [InlineData("ECDsaCng", "ECDSA")]
    [InlineData("System.Security.Cryptography.ECDsaCng", "ECDSA")]
    [InlineData("ECDH", "ECDH")]
    [InlineData("ECDiffieHellman", "ECDH")]
    [InlineData("ECDiffieHellmanCng", "ECDH")]
    public Task CryptoConfigAsymmetricNames_Report(string name, string algorithm) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var r = {{|#0:CryptoConfig.CreateFromName(\"{name}\")|}};", Vulnerable(algorithm));

    [Fact]
    public Task CryptoConfigWithConstructorArguments_Reports() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var r = {|#0:CryptoConfig.CreateFromName(\"RSA\", 2048)|};", Vulnerable("RSA"));

    [Fact]
    public Task AsymmetricAlgorithmCreateByName_Reports() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var r = {|#0:AsymmetricAlgorithm.Create(\"RSA\")|};", Vulnerable("RSA"));

    [Fact]
    public Task ConstFieldName_Resolves() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var r = {|#0:CryptoConfig.CreateFromName(Rsa)|};", Vulnerable("RSA"));

    [Fact]
    public Task ConcatenatedConstantName_Resolves() =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>("var r = {|#0:CryptoConfig.CreateFromName(\"System.Security.Cryptography.\" + \"RSA\")|};", Vulnerable("RSA"));

    [Theory]
    [InlineData("AES")]
    [InlineData("Rijndael")]
    [InlineData("SHA384")]
    [InlineData("SomethingElse")]
    public Task NamesWithoutAnAsymmetricClassification_ReportNothingForPqc001(string name) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>($"var r = CryptoConfig.CreateFromName(\"{name}\");");

    [Theory]
    [InlineData("SHA1", "SHA-1", 160)]
    [InlineData("SHA", "SHA-1", 160)]
    [InlineData("System.Security.Cryptography.SHA1", "SHA-1", 160)]
    [InlineData("System.Security.Cryptography.HashAlgorithm", "SHA-1", 160)]
    [InlineData("1.3.14.3.2.26", "SHA-1", 160)]
    [InlineData("MD5", "MD5", 128)]
    [InlineData("System.Security.Cryptography.MD5", "MD5", 128)]
    [InlineData("1.2.840.113549.2.5", "MD5", 128)]
    [InlineData("SHA256", "SHA-2", 256)]
    [InlineData("SHA-256", "SHA-2", 256)]
    [InlineData("System.Security.Cryptography.SHA256", "SHA-2", 256)]
    [InlineData("2.16.840.1.101.3.4.2.1", "SHA-2", 256)]
    public Task HashNames_ReportInCreateFromNameAndHashAlgorithmCreate(string name, string algorithm, int bits) =>
        Verify<HashStrengthAnalyzer>(
            $"var a = {{|#0:CryptoConfig.CreateFromName(\"{name}\")|}}; var b = {{|#1:HashAlgorithm.Create(\"{name}\")|}};",
            Hash(algorithm, bits), Hash(algorithm, bits, 1));

    [Theory]
    [InlineData("SHA384")]
    [InlineData("SHA-384")]
    [InlineData("2.16.840.1.101.3.4.2.2")]
    [InlineData("SHA512")]
    [InlineData("SHA-512")]
    [InlineData("2.16.840.1.101.3.4.2.3")]
    [InlineData("AES")]
    public Task StrongOrSymmetricHashNames_ReportNothing(string name) =>
        Verify<HashStrengthAnalyzer>($"var a = CryptoConfig.CreateFromName(\"{name}\"); var b = HashAlgorithm.Create(\"{name}\");");

    [Fact]
    public Task HashAlgorithmNameFromString_InSigning_Reports() =>
        Verify<HashStrengthAnalyzer>(
            "var r = rsa.SignData(data, {|#0:new HashAlgorithmName(\"SHA256\")|}, RSASignaturePadding.Pkcs1);",
            Hash("SHA-2", 256));

    [Fact]
    public Task HashAlgorithmNameFromString_InCertificateRequest_Reports() =>
        Verify<HashStrengthAnalyzer>(
            "var r = new CertificateRequest(\"CN=x\", rsa, {|#0:new HashAlgorithmName(\"SHA1\")|}, RSASignaturePadding.Pkcs1);",
            Hash("SHA-1", 160));

    [Fact]
    public Task HashAlgorithmNameFromString_Strong_ReportsNothing() =>
        Verify<HashStrengthAnalyzer>("var r = rsa.SignData(data, new HashAlgorithmName(\"SHA384\"), RSASignaturePadding.Pkcs1);");

    [Fact]
    public Task HashAlgorithmNameFromString_OutsideSigning_ReportsNothing() =>
        Verify<HashStrengthAnalyzer>("var r = new HashAlgorithmName(\"SHA1\");");

    private const string Csp = "RSACryptoServiceProvider csp = null; DSACryptoServiceProvider dsaCsp = null; byte[] sig = null; ";

    [Theory]
    [InlineData("var r = {|#0:csp.SignData(data, \"SHA1\")|};")]
    [InlineData("var r = {|#0:csp.SignData(data, 0, 1, \"SHA1\")|};")]
    [InlineData("var r = {|#0:csp.SignData(new System.IO.MemoryStream(), \"SHA1\")|};")]
    [InlineData("var r = {|#0:csp.VerifyData(data, \"SHA1\", sig)|};")]
    [InlineData("var r = {|#0:csp.SignHash(data, \"SHA1\")|};")]
    [InlineData("var r = {|#0:csp.VerifyHash(data, \"1.3.14.3.2.26\", sig)|};")]
    [InlineData("var r = {|#0:dsaCsp.SignHash(data, \"SHA1\")|};")]
    [InlineData("var r = {|#0:dsaCsp.VerifyHash(data, \"SHA1\", sig)|};")]
    [InlineData("const string name = \"SHA1\"; var r = {|#0:csp.SignData(data, name)|};")]
    [InlineData("var r = csp.SignHash(data, {|#0:CryptoConfig.MapNameToOID(\"SHA1\")|});")]
    [InlineData("var r = csp.SignData(data, {|#0:CryptoConfig.MapNameToOID(\"SHA1\")|});")]
    [InlineData("var r = dsaCsp.VerifyHash(data, {|#0:CryptoConfig.MapNameToOID(\"SHA1\")|}, sig);")]
    public Task HashNameInLegacySigning_Reports(string body) =>
        Verify<HashStrengthAnalyzer>(Csp + body, Hash("SHA-1", 160));

    [Fact]
    public Task HashNameInLegacySigning_ReportsTheHashTheNameSelects() =>
        Verify<HashStrengthAnalyzer>(
            Csp + "var a = {|#0:csp.SignData(data, \"MD5\")|}; var b = {|#1:csp.SignHash(data, \"2.16.840.1.101.3.4.2.1\")|};",
            Hash("MD5", 128), Hash("SHA-2", 256, 1));

    [Theory]
    [InlineData("var r = csp.SignData(data, \"SHA384\");")]
    [InlineData("var r = csp.SignHash(data, CryptoConfig.MapNameToOID(\"SHA512\"));")]
    [InlineData("var r = csp.SignData(data, SHA384.Create());")]
    [InlineData("var r = csp.SignData(data, typeof(SHA384));")]
    [InlineData("var r = csp.SignHash(data, null);")]
    [InlineData("var r = CryptoConfig.MapNameToOID(\"SHA1\");")]
    public Task StrongOrOutOfScopeLegacySigning_ReportsNothing(string body) =>
        Verify<HashStrengthAnalyzer>(Csp + body);

    [Fact]
    public Task NameFactories_AreNotPqc010Findings() =>
        Verify<RsaKeySizeAnalyzer>("var r = CryptoConfig.CreateFromName(\"RSA\"); var s = AsymmetricAlgorithm.Create(\"RSA\");");
}
