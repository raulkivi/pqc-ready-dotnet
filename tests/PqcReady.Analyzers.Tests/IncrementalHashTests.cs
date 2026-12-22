using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class IncrementalHashTests
{
    private static string Source(string statement) =>
        $$"""
        using System.Security.Cryptography;
        class C { const string Fingerprint = "SHA1"; void M(byte[] key, string name) { {{statement}} } }
        """;

    [Theory]
    [InlineData("var h = IncrementalHash.CreateHash({|#0:HashAlgorithmName.SHA1|});")]
    [InlineData("var h = IncrementalHash.CreateHash({|#0:new HashAlgorithmName(Fingerprint)|});")]
    [InlineData("var h = IncrementalHash.CreateHMAC({|#0:HashAlgorithmName.SHA1|}, key);")]
    public Task AHashBelow384Bits_Reports(string statement) =>
        VerifyAsync<HashStrengthAnalyzer>(
            Source(statement),
            Hidden(DiagnosticIds.PQC011, "'SHA-1' with 160-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    [Fact]
    public Task AStrongHash_ReportsNothing() =>
        VerifyAsync<HashStrengthAnalyzer>(Source("var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA384);"));

    [Fact]
    public Task ARunTimeName_IsPqc005() =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            Source("var h = IncrementalHash.CreateHash({|#0:new HashAlgorithmName(name)|});"),
            Info(DiagnosticIds.PQC005).WithLocation(0));
}
