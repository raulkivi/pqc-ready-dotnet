using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>The hash inside password-based key derivation (PQC011), which the oldest overloads choose without naming it.</summary>
public class KeyDerivationHashTests
{
    private static Task Verify(string statement, ReferenceAssemblies references, params DiagnosticResult[] expected) =>
        VerifyAsync<HashStrengthAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB0041, SYSLIB0060
            using System.Security.Cryptography;
            class C { void M(string password, byte[] salt, string name, HashAlgorithmName hash) { {{statement}} } }
            """,
            references,
            expected);

    private static DiagnosticResult Below(string algorithm, int bits) =>
        Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0);

    [Theory]
    [InlineData("var k = {|#0:new Rfc2898DeriveBytes(password, salt)|};")]
    [InlineData("var k = {|#0:new Rfc2898DeriveBytes(password, salt, 1000)|};")]
    [InlineData("var k = {|#0:new Rfc2898DeriveBytes(password, 16)|};")]
    [InlineData("var k = {|#0:new PasswordDeriveBytes(password, salt)|};")]
    public async Task AnOverloadWithoutAHash_ReportsSha1(string statement)
    {
        await Verify(statement, Net48, Below("SHA-1", 160));
        await Verify(statement, Net80, Below("SHA-1", 160));
    }

    [Theory]
    [InlineData("var k = new Rfc2898DeriveBytes(password, salt, 1000, {|#0:HashAlgorithmName.SHA1|});", "SHA-1", 160)]
    [InlineData("var k = new Rfc2898DeriveBytes(password, salt, 1000, {|#0:HashAlgorithmName.SHA256|});", "SHA-2", 256)]
    [InlineData("var k = {|#0:new PasswordDeriveBytes(password, salt, \"MD5\", 100)|};", "MD5", 128)]
    public Task ANamedHashBelow384Bits_IsReportedOnce(string statement, string algorithm, int bits) =>
        Verify(statement, Net48, Below(algorithm, bits));

    [Fact]
    public Task StaticPbkdf2_ReportsItsHash() =>
        Verify("var k = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1000, {|#0:HashAlgorithmName.SHA256|}, 32);", Net80, Below("SHA-2", 256));

    [Theory]
    [InlineData("var k = new Rfc2898DeriveBytes(password, salt, 1000, HashAlgorithmName.SHA384);")]
    [InlineData("var k = new Rfc2898DeriveBytes(password, salt, 1000, hash);")]
    [InlineData("var k = new PasswordDeriveBytes(password, salt, \"SHA512\", 100);")]
    [InlineData("var k = new PasswordDeriveBytes(password, salt, name, 100);")]
    public Task AStrongOrUnknownHash_ReportsNothing(string statement) => Verify(statement, Net48);

    [Fact]
    public Task ARunTimeHashName_IsPqc005() =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            """
            using System.Security.Cryptography;
            class C { void M(string password, byte[] salt, string name) { var k = {|#0:new PasswordDeriveBytes(password, salt, name, 100)|}; } }
            """,
            Net48,
            Info(DiagnosticIds.PQC005).WithLocation(0));
}
