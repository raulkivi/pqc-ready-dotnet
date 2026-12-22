using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class HashStrengthAnalyzerTests
{
    private static Task Verify(string statement, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<HashStrengthAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB0021
            using System.Security.Cryptography;
            using System.Security.Cryptography.X509Certificates;
            class C { void M(RSA rsa, ECDsa ecdsa, DSA dsa, byte[] data, byte[] hash, byte[] sig) { {{statement}} } }
            """,
            expected);

    private static Microsoft.CodeAnalysis.Testing.DiagnosticResult Sha2(int bits = 256) =>
        Hidden(DiagnosticIds.PQC011, $"'SHA-2' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0);

    public static TheoryData<string> Sha2Statements() => new()
    {
        "var r = {|#0:SHA256.HashData(data)|};",
        "var r = {|#0:SHA256.Create()|};",
        "var r = {|#0:new SHA256Managed()|};",
        "var r = {|#0:new SHA256CryptoServiceProvider()|};",
        "var r = new CertificateRequest(\"CN=x\", rsa, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pkcs1);",
        "var r = new CertificateRequest(\"CN=x\", ecdsa, {|#0:HashAlgorithmName.SHA256|});",
        "var r = rsa.SignData(data, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pkcs1);",
        "var r = rsa.SignHash(hash, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pkcs1);",
        "var r = rsa.VerifyData(data, sig, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pkcs1);",
        "var r = rsa.VerifyHash(hash, sig, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pkcs1);",
        "var r = ecdsa.SignData(data, {|#0:HashAlgorithmName.SHA256|});",
        "var r = ecdsa.VerifyData(data, sig, {|#0:HashAlgorithmName.SHA256|});",
        "var r = rsa.TrySignData(data, sig, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pkcs1, out var n);",
        "var r = rsa.TrySignHash(hash, sig, {|#0:HashAlgorithmName.SHA256|}, RSASignaturePadding.Pss, out var n);",
        "var r = ecdsa.TrySignData(data, sig, {|#0:HashAlgorithmName.SHA256|}, out var n);",
        "var r = ecdsa.TrySignData(data, sig, {|#0:HashAlgorithmName.SHA256|}, DSASignatureFormat.Rfc3279DerSequence, out var n);",
        "var r = dsa.TrySignData(data, sig, {|#0:HashAlgorithmName.SHA256|}, out var n);",
    };

    [Theory, MemberData(nameof(Sha2Statements))]
    public Task Sha256InSignatureOrDirectUse_Reports(string statement) => Verify(statement, Sha2());

    [Theory]
    [InlineData("var r = {|#0:SHA3_256.HashData(data)|};")]
    [InlineData("var r = {|#0:SHA3_384.HashData(data)|};")]
    [InlineData("var r = {|#0:SHA3_512.Create()|};")]
    [InlineData("var r = rsa.SignData(data, {|#0:HashAlgorithmName.SHA3_256|}, RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = rsa.SignData(data, {|#0:HashAlgorithmName.SHA3_384|}, RSASignaturePadding.Pkcs1);")]
    public Task Sha3_AtAnySize_ReportsNotListedInCnsa2(string statement) =>
        Verify(statement, Hidden(DiagnosticIds.PQC011, "'SHA-3' is not listed in CNSA 2.0 (SHA-384 and SHA-512 from FIPS 180-4 are)").WithLocation(0));

    [Theory]
    [InlineData("var r = SHA384.HashData(data);")]
    [InlineData("var r = SHA512.Create();")]
    [InlineData("var r = new CertificateRequest(\"CN=x\", rsa, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pss);")]
    [InlineData("var r = new HashAlgorithmName(\"SHA256\");")]
    [InlineData("var r = HashAlgorithmName.SHA256;")]
    [InlineData("var r = new Rfc2898DeriveBytes(\"pw\", data, 1000, HashAlgorithmName.SHA256);")]
    [InlineData("using var h = SHA384.Create(); var r = h.ComputeHash(data);")]
    public Task StrongOrOutOfScope_ReportsNothing(string statement) => Verify(statement);

    [Theory]
    [InlineData("var r = {|#0:SHA1.HashData(data)|};", "SHA-1", 160)]
    [InlineData("var r = {|#0:SHA1.Create()|};", "SHA-1", 160)]
    [InlineData("var r = {|#0:new SHA1Managed()|};", "SHA-1", 160)]
    [InlineData("var r = new CertificateRequest(\"CN=x\", rsa, {|#0:HashAlgorithmName.SHA1|}, RSASignaturePadding.Pkcs1);", "SHA-1", 160)]
    [InlineData("var r = rsa.SignData(data, {|#0:HashAlgorithmName.SHA1|}, RSASignaturePadding.Pkcs1);", "SHA-1", 160)]
    [InlineData("var r = {|#0:SHA1.TryHashData(data, sig, out var n)|};", "SHA-1", 160)]
    [InlineData("var r = {|#0:MD5.HashData(data)|};", "MD5", 128)]
    [InlineData("var r = rsa.SignData(data, {|#0:HashAlgorithmName.MD5|}, RSASignaturePadding.Pkcs1);", "MD5", 128)]
    public Task Sha1AndMd5_Report(string statement, string algorithm, int bits) =>
        Verify(statement, Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    [Theory]
    [InlineData("MD5", "MD5", 128)]
    [InlineData("SHA1", "SHA-1", 160)]
    [InlineData("sha1", "SHA-1", 160)]
    [InlineData("SHA256", "SHA-2", 256)]
    public Task FormsAuthenticationPasswordHash_Reports(string format, string algorithm, int bits) =>
        VerifyAsync<HashStrengthAnalyzer>(
            PasswordHash($"\"{format}\""),
            Net48Web,
            Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    [Theory]
    [InlineData("\"SHA512\"")]
    [InlineData("\"Clear\"")]
    [InlineData("format")]
    public Task FormsAuthenticationStrongOrUnknownFormat_ReportsNothing(string format) =>
        VerifyAsync<HashStrengthAnalyzer>(PasswordHash(format), Net48Web);

    [Fact]
    public Task FormsAuthenticationFormatNamedAtRunTime_IsPqc005() =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(PasswordHash("format"), Net48Web, Info(DiagnosticIds.PQC005).WithLocation(0));

    private static string PasswordHash(string format) =>
        $$"""
        using System.Web.Security;
        class C { string M(string password, string format) { return {|#0:FormsAuthentication.HashPasswordForStoringInConfigFile(password, {{format}})|}; } }
        """;

    [Fact]
    public Task UnrelatedHashNamedType_ReportsNothing() =>
        VerifyAsync<HashStrengthAnalyzer>(
            """
            class SHA256 { public static byte[] HashData(byte[] d) => d; }
            class C { void M() { var r = SHA256.HashData(new byte[1]); } }
            """);
}
