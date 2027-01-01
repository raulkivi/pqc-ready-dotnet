using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>One Visual Basic case per rule; the rules share their IOperation logic with C#, so messages equal the C# ones.</summary>
public class VisualBasicRulesTests
{
    private const string Header = "Imports System.Security.Cryptography\n";
    private const string Tls12Text = "TLS 1.2 is below TLS 1.3 (NSA action 2; OMB M-26-15: TLS 1.3 by 2030-01-02)";

    private static string Body(string imports, string statement) =>
        $"{imports}Class C\n    Sub M()\n        {statement}\n    End Sub\nEnd Class\n";

    [Fact]
    public Task Pqc001_RsaCreate_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
        Body(Header, "Dim r = {|#0:RSA.Create(2048)|}"),
        Net80,
        Warning(DiagnosticIds.PQC001, QuantumVulnerableAsymmetricAlgorithmAnalyzerTests.Text("RSA")).WithLocation(0));

    [Fact]
    public Task Pqc002_CertificateRequestWithRsaKey_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<QuantumVulnerableCertificateKeyAnalyzer>(
        $"{Header}Imports System.Security.Cryptography.X509Certificates\nClass C\n    Sub M(key As RSA)\n        Dim r = {{|#0:New CertificateRequest(\"CN=x\", key, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1)|}}\n    End Sub\nEnd Class\n",
        Net80,
        Warning(
            DiagnosticIds.PQC002,
            "Certificate request uses a quantum-vulnerable key (RSA; CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)").WithLocation(0));

    [Fact]
    public Task Pqc003_BouncyCastleEd25519_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<EdDsaAnalyzer>(
        Body("Imports Org.BouncyCastle.Crypto.Generators\n", "Dim r = {|#0:New Ed25519KeyPairGenerator()|}"),
        EdDsaPackages,
        Warning(DiagnosticIds.PQC003, "'EdDSA' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)").WithLocation(0));

    [Fact]
    public Task Pqc006_BouncyCastleX25519_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<X25519X448Analyzer>(
        Body("Imports Org.BouncyCastle.Crypto.Agreement\n", "Dim r = {|#0:New X25519Agreement()|}"),
        EdDsaPackages,
        Warning(DiagnosticIds.PQC006, X25519X448AnalyzerTests.Text("X25519")).WithLocation(0));

    [Fact]
    public Task Pqc007_Dsa_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<DsaAnalyzer>(
        Body("Imports System.Security.Cryptography\n", "Dim d = {|#0:DSA.Create()|}"),
        Net80,
        new Microsoft.CodeAnalysis.Testing.DiagnosticResult(DiagnosticIds.PQC007, Microsoft.CodeAnalysis.DiagnosticSeverity.Error)
            .WithArguments(DsaAnalyzerTests.Text).WithLocation(0));

    [Fact]
    public Task Pqc008_Pairing_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<PairingAnalyzer>(
        "Namespace Global.CkzgLib\n    Public Class Ckzg\n        Public Shared Sub VerifyKzgProof()\n        End Sub\n    End Class\nEnd Namespace\nClass C\n    Sub M()\n        {|#0:CkzgLib.Ckzg.VerifyKzgProof()|}\n        Dim t = GetType(CkzgLib.Ckzg)\n    End Sub\nEnd Class\n",
        Net80,
        Error(DiagnosticIds.PQC008, PairingAnalyzerTests.Text).WithLocation(0));

    [Fact]
    public Task Pqc014_TripleDes_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<LegacyBlockCipherAnalyzer>(
        Body("Imports System.Security.Cryptography\n", "Dim d = {|#0:TripleDES.Create()|}"),
        Net80,
        Hidden(DiagnosticIds.PQC014, LegacyBlockCipherAnalyzerTests.Text).WithLocation(0));

    [Fact]
    public Task Pqc015_NamedGroup_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<DeprecatedDhGroupAnalyzer>(
        Body("Imports Org.BouncyCastle.Crypto.Agreement\n", "Dim g = {|#0:DHStandardGroups.rfc5114_2048_224|}"),
        BouncyCastle18,
        Error(DiagnosticIds.PQC015, DeprecatedDhGroupAnalyzerTests.Text("DH-Group-23")).WithLocation(0));

    [Fact]
    public Task Pqc004_ProtocolInObjectInitializer_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<LegacyTlsProtocolAnalyzer>(
        Body("Imports System.Net.Http\nImports System.Security.Authentication\n", "Dim h = New HttpClientHandler With {.SslProtocols = {|#0:SslProtocols.Tls12|}}"),
        Net80,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task Pqc004_ComparisonIsInspection_ReportsNothing() => VisualBasicAnalyzerVerifier.VerifyAsync<LegacyTlsProtocolAnalyzer>(
        "Imports System.Security.Authentication\nClass C\n    Function M(p As SslProtocols) As Boolean\n        If p = SslProtocols.Tls12 Then Return True\n        Return False\n    End Function\nEnd Class\n",
        Net80);

    [Theory]
    [InlineData("ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol And Not (SecurityProtocolType.Ssl3 Or SecurityProtocolType.Tls Or SecurityProtocolType.Tls11)")]
    [InlineData("If (s.SslProtocol And SslProtocols.Tls) <> 0 Then Return")]
    [InlineData("If s.SslProtocol.HasFlag(SslProtocols.Tls11) Then Return")]
    public Task Pqc004_RemovalOrFlagTest_ReportsNothing(string statement) => VisualBasicAnalyzerVerifier.VerifyAsync<LegacyTlsProtocolAnalyzer>(
        $"Imports System.Net\nImports System.Net.Security\nImports System.Security.Authentication\nClass C\n    Sub M(s As SslStream)\n        {statement}\n    End Sub\nEnd Class\n",
        Net80);

    [Fact]
    public Task Pqc004_OrInAssignment_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<LegacyTlsProtocolAnalyzer>(
        Body("Imports System.Net\n", "ServicePointManager.SecurityProtocol = ServicePointManager.SecurityProtocol Or {|#0:SecurityProtocolType.Tls12|}"),
        Net80,
        Warning(DiagnosticIds.PQC004, Tls12Text).WithLocation(0));

    [Fact]
    public Task Pqc005_RuntimeName_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
        $"{Header}Class C\n    Sub M(name As String)\n        Dim a = {{|#0:CryptoConfig.CreateFromName(name)|}}\n    End Sub\nEnd Class\n",
        Net80,
        new Microsoft.CodeAnalysis.Testing.DiagnosticResult(DiagnosticIds.PQC005, Microsoft.CodeAnalysis.DiagnosticSeverity.Info).WithLocation(0));

    [Fact]
    public Task Pqc010_RsaCreate_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<RsaKeySizeAnalyzer>(
        Body(Header, "Dim r = RSA.Create({|#0:2048|})"),
        Net80,
        Info(DiagnosticIds.PQC010, "'RSA' with 2048-bit key is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    [Fact]
    public Task Pqc011_Sha256_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<HashStrengthAnalyzer>(
        Body(Header, "Dim h = {|#0:SHA256.HashData(New Byte() {})|}"),
        Net80,
        Hidden(DiagnosticIds.PQC011, "'SHA-2' with 256-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    [Fact]
    public Task Pqc012_NistP256_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<EccCurveAnalyzer>(
        Body(Header, "Dim e = ECDsa.Create({|#0:ECCurve.NamedCurves.nistP256|})"),
        Net80,
        Warning(DiagnosticIds.PQC012, "'ECDSA' with curve P-256 is outside P-384 and P-521 (NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384)").WithLocation(0));

    [Fact]
    public Task Pqc012_KeySizeOverriddenByGenerateKey_ReportsNothing() => VisualBasicAnalyzerVerifier.VerifyAsync<EccCurveAnalyzer>(
        Body(Header, "Dim e = ECDsa.Create()\n        e.KeySize = 256\n        e.GenerateKey(ECCurve.NamedCurves.nistP384)"),
        Net80);

    [Fact]
    public Task Pqc013_AesKeySizeAssignment_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<AesKeySizeAnalyzer>(
        Body(Header, "Dim a = Aes.Create()\n        {|#0:a.KeySize = 128|}"),
        Net80,
        Hidden(DiagnosticIds.PQC013, "'AES' with 128-bit key is below the CNSA 1.0 interim (minimum 256 bits)").WithLocation(0));

    [Fact]
    public Task Pqc020_MLDsa_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<PqcAlgorithmInventoryAnalyzer>(
        Body(Header, "Dim k = {|#0:MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)|}"),
        Net100,
        Hidden(DiagnosticIds.PQC020, "'ML-DSA' is a post-quantum algorithm (inventory)").WithLocation(0));

    [Fact]
    public Task Pqc021_MLKem512_Reports() => VisualBasicAnalyzerVerifier.VerifyAsync<PqcParameterSetAnalyzer>(
        Body(Header, "Dim k = MLKem.GenerateKey({|#0:MLKemAlgorithm.MLKem512|})"),
        Net100,
        Info(
            DiagnosticIds.PQC021,
            "'ML-KEM-512' is below the CNSA 2.0 parameter set (ML-KEM-1024) (NIST IR 8547 recommends ML-KEM-768 as the general default; CNSA 2.0 requires ML-KEM-1024)").WithLocation(0));
}
