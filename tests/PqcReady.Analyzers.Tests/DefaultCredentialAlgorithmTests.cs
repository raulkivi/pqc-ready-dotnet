using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>Credential constructors that name no algorithm, so the library picks it.</summary>
public class DefaultCredentialAlgorithmTests
{
    private const string Sha256Text = "'SHA-2' with 256-bit output is below the CNSA 1.0 interim (minimum 384 bits)";
    private const string Aes128Text = "'AES' with 128-bit key is below the CNSA 1.0 interim (minimum 256 bits)";

    private static string Token(string statement) =>
        $$"""
        using Microsoft.IdentityModel.Tokens;
        using System.Security.Cryptography.X509Certificates;
        class C { void M(SecurityKey key, SymmetricSecurityKey shared, X509Certificate2 cert) { {{statement}} } }
        """;

    private static string Framework(string statement) =>
        $$"""
        using System.IdentityModel.Tokens;
        using System.Security.Cryptography.X509Certificates;
        class C { void M(SecurityKeyIdentifier id, X509Certificate2 cert, EncryptingCredentials wrapping) { {{statement}} } }
        """;

    private static Task VerifyToken<TAnalyzer>(string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyAsync<TAnalyzer>(Token(statement), IdentityModelTokens, expected);

    private static Task VerifyFramework<TAnalyzer>(string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        VerifyAsync<TAnalyzer>(Framework(statement), Net48IdentityModel, expected);

    private static DiagnosticResult Pqc001() => new DiagnosticResult(DiagnosticIds.PQC001, DiagnosticSeverity.Warning).WithLocation(0);

    [Theory]
    [InlineData("var c = {|#0:new X509SigningCredentials(cert)|};")]
    [InlineData("X509SigningCredentials c = {|#0:new(cert)|};")]
    [InlineData("var c = {|#0:new X509EncryptingCredentials(cert)|};")]
    public Task ATokenDefault_IsPqc001(string statement) =>
        VerifyToken<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement, Pqc001());

    [Theory]
    [InlineData("var c = {|#0:new X509SigningCredentials(cert)|};")]
    [InlineData("var c = {|#0:new X509EncryptingCredentials(cert)|};")]
    public Task ATokenDefaultHash_IsPqc011(string statement) =>
        VerifyToken<HashStrengthAnalyzer>(statement, Hidden(DiagnosticIds.PQC011, Sha256Text).WithLocation(0));

    [Fact]
    public Task ATokenDefaultContentEncryption_IsPqc013() =>
        VerifyToken<AesKeySizeAnalyzer>(
            "var c = {|#0:new X509EncryptingCredentials(cert)|};",
            Hidden(DiagnosticIds.PQC013, Aes128Text).WithLocation(0));

    [Theory]
    [InlineData("var c = {|#0:new X509SigningCredentials(cert)|};")]
    [InlineData("var c = {|#0:new X509SigningCredentials(cert, id)|};")]
    [InlineData("var c = {|#0:new X509EncryptingCredentials(cert)|};")]
    [InlineData("var c = {|#0:new X509EncryptingCredentials(cert, id)|};")]
    [InlineData("var c = {|#0:new EncryptedKeyEncryptingCredentials(cert)|};")]
    public Task AFrameworkDefault_IsPqc001(string statement) =>
        VerifyFramework<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement, Pqc001());

    // Signature and digest both default to SHA-256; one construction gets one finding for it.
    [Theory]
    [InlineData("var c = {|#0:new X509SigningCredentials(cert)|};")]
    [InlineData("var c = {|#0:new X509SigningCredentials(cert, id)|};")]
    public Task AFrameworkDefaultHash_IsOnePqc011(string statement) =>
        VerifyFramework<HashStrengthAnalyzer>(statement, Hidden(DiagnosticIds.PQC011, Sha256Text).WithLocation(0));

    [Fact]
    public Task AVisualBasicDefault_IsPqc001() =>
        VisualBasicAnalyzerVerifier.VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            """
            Imports System.IdentityModel.Tokens
            Imports System.Security.Cryptography.X509Certificates
            Class C
                Sub M(cert As X509Certificate2)
                    Dim c = {|#0:New X509SigningCredentials(cert)|}
                End Sub
            End Class
            """,
            Net48IdentityModel,
            Pqc001());

    // The named algorithm is reported at its argument, and the construction adds nothing.
    [Theory]
    [InlineData("var c = new X509SigningCredentials(cert, {|#0:SecurityAlgorithms.RsaSha256|});")]
    [InlineData("var c = new X509SigningCredentials(cert, {|#0:\"RS256\"|});")]
    [InlineData("var c = new X509EncryptingCredentials(cert, {|#0:SecurityAlgorithms.RsaOAEP|}, SecurityAlgorithms.Aes128CbcHmacSha256);")]
    public Task ANamedTokenAlgorithm_IsReportedOnce(string statement) =>
        VerifyToken<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement, Pqc001());

    [Theory]
    [InlineData("var c = new X509SigningCredentials(cert, id, {|#0:SecurityAlgorithms.RsaSha256Signature|}, SecurityAlgorithms.Sha256Digest);")]
    [InlineData("var c = new X509EncryptingCredentials(cert, {|#0:SecurityAlgorithms.RsaOaepKeyWrap|});")]
    [InlineData("var c = new EncryptedKeyEncryptingCredentials(cert, {|#0:SecurityAlgorithms.RsaOaepKeyWrap|}, 256, SecurityAlgorithms.Aes256Encryption);")]
    public Task ANamedFrameworkAlgorithm_IsReportedOnce(string statement) =>
        VerifyFramework<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement, Pqc001());

    [Theory]
    [InlineData("var c = new X509SigningCredentials(cert, SecurityAlgorithms.RsaSha384);")]
    [InlineData("var c = new X509EncryptingCredentials(cert, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);")]
    [InlineData("var c = new EncryptingCredentials(shared, SecurityAlgorithms.Aes256CbcHmacSha512);")]
    public async Task ANamedStrongTokenAlgorithm_ReportsNoDefault(string statement)
    {
        await VerifyToken<HashStrengthAnalyzer>(statement);
        await VerifyToken<AesKeySizeAnalyzer>(statement);
    }

    // The data encryption default is AES-256, which is approved. A key wrap names no hash of its own.
    [Theory]
    [InlineData("var c = new X509EncryptingCredentials(cert);")]
    [InlineData("var c = new EncryptedKeyEncryptingCredentials(cert);")]
    public async Task AFrameworkEncryptionDefault_AddsNoCipherOrHashFinding(string statement)
    {
        await VerifyFramework<AesKeySizeAnalyzer>(statement);
        await VerifyFramework<LegacyBlockCipherAnalyzer>(statement);
        await VerifyFramework<HashStrengthAnalyzer>(statement);
    }

    // The wrapping credentials carry the public-key algorithm and are reported where they are created.
    [Fact]
    public Task SuppliedWrappingCredentials_ReportNoDefault() =>
        VerifyFramework<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            "var c = new EncryptedKeyEncryptingCredentials(wrapping, 256, SecurityAlgorithms.Aes256Encryption); var e = new EncryptingCredentials();");
}
