using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>
/// Visual Basic declares locals differently from C#: <c>Dim x As New T()</c> puts the initializer on the declaration, and
/// <c>New Byte(15) {}</c> names the upper bound. Each rule that follows a local or sizes an array is checked here.
/// </summary>
public class VisualBasicLocalsTests
{
    private const string Aes128 = "'AES' with 128-bit key is below the CNSA 1.0 interim (minimum 256 bits)";

    private static string Body(string statements) =>
        $"Imports System.Security.Cryptography\nClass C\n    Sub M()\n        {statements.Replace("\n", "\n        ")}\n    End Sub\nEnd Class\n";

    // Legal Visual Basic (warning BC42104); following the initializer must stop instead of overflowing the stack.
    [Theory]
    [InlineData("Dim key As Byte() = key\nDim g = New AesGcm(key, 16)")]
    public Task Pqc013_SelfReferentialLocal_ReportsNothing(string statements) =>
        VisualBasicAnalyzerVerifier.VerifyAsync<AesKeySizeAnalyzer>(Body(statements), Net80);

    [Fact]
    public Task Pqc012_SelfReferentialCurve_ReportsNothing() =>
        VisualBasicAnalyzerVerifier.VerifyAsync<EccCurveAnalyzer>(Body("Dim curve As ECCurve = curve\nDim e = ECDsa.Create(curve)"), Net80);

    [Theory]
    [InlineData("Dim rsa As {|#0:New RSACryptoServiceProvider()|}")]
    [InlineData("Dim rsa = {|#0:New RSACryptoServiceProvider()|}")]
    public Task Pqc010_TypeDefaultOfLocal_Reports(string statements) =>
        VisualBasicAnalyzerVerifier.VerifyAsync<RsaKeySizeAnalyzer>(
            Body(statements),
            Net80,
            Info(DiagnosticIds.PQC010, "'RSA' with 1024-bit key (type default) is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    [Fact]
    public Task Pqc010_ResizedAsNewLocal_ReportsAtTheSize() =>
        VisualBasicAnalyzerVerifier.VerifyAsync<RsaKeySizeAnalyzer>(
            Body("Dim rsa As New RSACryptoServiceProvider()\n{|#0:rsa.KeySize = 2048|}"),
            Net80,
            Info(DiagnosticIds.PQC010, "'RSA' with 2048-bit key is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    [Theory]
    [InlineData("Dim key = RandomNumberGenerator.GetBytes(16)\nDim g = New AesGcm({|#0:key|}, 16)")]
    [InlineData("Dim key As Byte() = RandomNumberGenerator.GetBytes(16)\nDim g = New AesGcm({|#0:key|}, 16)")]
    public Task Pqc013_KeyInLocal_Reports(string statements) =>
        VisualBasicAnalyzerVerifier.VerifyAsync<AesKeySizeAnalyzer>(
            Body(statements),
            Net80,
            Hidden(DiagnosticIds.PQC013, Aes128).WithLocation(0));

    // New Byte(15) {} has upper bound 15: 16 bytes, a 128-bit key.
    [Theory]
    [InlineData("Dim g = New AesGcm({|#0:New Byte(15) {}|}, 16)")]
    [InlineData("Dim g = New AesCcm({|#0:New Byte(15) {}|})")]
    [InlineData("Dim a = Aes.Create()\n{|#0:a.Key = New Byte(15) {}|}")]
    [InlineData("Dim key = New Byte(15) {}\nDim g = New AesGcm({|#0:key|}, 16)")]
    [InlineData("Dim key(15) As Byte\nDim g = New AesGcm({|#0:key|}, 16)")]
    [InlineData("Dim g = New AesGcm({|#0:New Byte() {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}|}, 16)")]
    public Task Pqc013_ArrayByUpperBound_Reports128Bits(string statements) =>
        VisualBasicAnalyzerVerifier.VerifyAsync<AesKeySizeAnalyzer>(
            Body(statements),
            Net80,
            Hidden(DiagnosticIds.PQC013, Aes128).WithLocation(0));

    [Theory]
    [InlineData("Dim g = New AesGcm(New Byte(31) {}, 16)")]
    [InlineData("Dim a = Aes.Create()\na.Key = New Byte(31) {}")]
    public Task Pqc013_Aes256Array_ReportsNothing(string statements) =>
        VisualBasicAnalyzerVerifier.VerifyAsync<AesKeySizeAnalyzer>(Body(statements), Net80);

    [Theory]
    [InlineData("Dim p As New ECParameters With {.Curve = ECCurve.NamedCurves.nistP256}\nDim e = ECDsa.Create({|#0:p|})")]
    [InlineData("Dim p = New ECParameters With {.Curve = ECCurve.NamedCurves.nistP256}\nDim e = ECDsa.Create({|#0:p|})")]
    [InlineData("Dim curve = ECCurve.NamedCurves.nistP256\nDim e = ECDsa.Create({|#0:curve|})")]
    [InlineData("Dim curve As ECCurve = ECCurve.NamedCurves.nistP256\nDim e = ECDsa.Create({|#0:curve|})")]
    public Task Pqc012_CurveInLocalParameters_Reports(string statements) =>
        VisualBasicAnalyzerVerifier.VerifyAsync<EccCurveAnalyzer>(
            Body(statements),
            Net80,
            Warning(DiagnosticIds.PQC012, "'ECDSA' with curve P-256 is outside P-384 and P-521 (NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384)").WithLocation(0));

    [Theory]
    [InlineData("Dim key As New RSACng(2048)")]
    [InlineData("Dim key = RSA.Create(2048)")]
    public async Task Pqc002_CarriesTheKeySizeOfALocalKey(string declaration)
    {
        var diagnostics = await AnalyzerRun.VisualBasicDiagnosticsAsync<QuantumVulnerableCertificateKeyAnalyzer>(
            Body($"{declaration}\nDim r = New X509Certificates.CertificateRequest(\"CN=a\", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)"),
            Net80);

        Assert.Equal("2048", Assert.Single(diagnostics).Properties[PqcReady.Core.DiagnosticProperties.KeySizeBits]);
    }
}
