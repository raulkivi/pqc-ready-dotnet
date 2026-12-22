using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>The hash inside an HMAC type (PQC011) and the Triple DES MAC (PQC014).</summary>
public class HmacHashTests
{
    private static string Source(string statement) =>
        $$"""
        #pragma warning disable SYSLIB0007, SYSLIB0045
        using System.Security.Cryptography;
        class C { void M(byte[] key, byte[] data, string name) { {{statement}} } }
        """;

    private static DiagnosticResult Below(string algorithm, int bits) =>
        Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0);

    [Theory]
    [InlineData("var h = {|#0:new HMACSHA1(key)|};", "SHA-1", 160)]
    [InlineData("var h = {|#0:new HMACSHA1()|};", "SHA-1", 160)]
    [InlineData("var h = {|#0:new HMACMD5(key)|};", "MD5", 128)]
    [InlineData("var h = {|#0:new HMACSHA256(key)|};", "SHA-2", 256)]
    [InlineData("var h = {|#0:HMAC.Create()|};", "SHA-1", 160)]
    [InlineData("var h = {|#0:KeyedHashAlgorithm.Create()|};", "SHA-1", 160)]
    [InlineData("var h = {|#0:HMAC.Create(\"HMACSHA256\")|};", "SHA-2", 256)]
    [InlineData("var h = {|#0:KeyedHashAlgorithm.Create(\"HMACMD5\")|};", "MD5", 128)]
    [InlineData("var h = {|#0:HashAlgorithm.Create(\"System.Security.Cryptography.HMACSHA1\")|};", "SHA-1", 160)]
    [InlineData("var h = {|#0:CryptoConfig.CreateFromName(\"System.Security.Cryptography.HMAC\")|};", "SHA-1", 160)]
    public async Task AnHmacBelow384Bits_Reports(string statement, string algorithm, int bits)
    {
        await VerifyAsync<HashStrengthAnalyzer>(Source(statement), Net48, Below(algorithm, bits));
        await VerifyAsync<HashStrengthAnalyzer>(Source(statement), Net80, Below(algorithm, bits));
    }

    [Fact]
    public Task StaticHashData_Reports() =>
        VerifyAsync<HashStrengthAnalyzer>(Source("var h = {|#0:HMACSHA256.HashData(key, data)|};"), Net80, Below("SHA-2", 256));

    [Fact]
    public Task HmacSha3_ReportsNotListedInCnsa2() =>
        VerifyAsync<HashStrengthAnalyzer>(
            Source("var h = {|#0:new HMACSHA3_384(key)|};"),
            Net80,
            Hidden(DiagnosticIds.PQC011, "'SHA-3' is not listed in CNSA 2.0 (SHA-384 and SHA-512 from FIPS 180-4 are)").WithLocation(0));

    [Theory]
    [InlineData("var h = new HMACSHA384(key);")]
    [InlineData("var h = new HMACSHA512(key);")]
    [InlineData("var h = HMAC.Create(\"HMACSHA512\");")]
    [InlineData("var h = HMAC.Create(name);")]
    [InlineData("var h = new HMACRIPEMD160(key);")]
    [InlineData("var h = new HMACSHA384(key); var r = h.ComputeHash(data);")]
    public Task AStrongOrUnclassifiedHmac_ReportsNothing(string statement) => VerifyAsync<HashStrengthAnalyzer>(Source(statement), Net48);

    [Theory]
    [InlineData("var h = {|#0:HMAC.Create(name)|};")]
    [InlineData("var h = {|#0:KeyedHashAlgorithm.Create(name)|};")]
    public Task ARunTimeName_IsPqc005(string statement) =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(Source(statement), Net48, Info(DiagnosticIds.PQC005).WithLocation(0));

    [Theory]
    [InlineData("var h = {|#0:new MACTripleDES(key)|};")]
    [InlineData("var h = {|#0:KeyedHashAlgorithm.Create(\"MACTripleDES\")|};")]
    public Task TheTripleDesMac_IsPqc014(string statement) =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Source(statement), Net48, new DiagnosticResult(DiagnosticIds.PQC014, Microsoft.CodeAnalysis.DiagnosticSeverity.Hidden).WithLocation(0));
}
