using Microsoft.CodeAnalysis.Testing;
using Microsoft.CodeAnalysis.CSharp.Testing;
using PqcReady.Analyzers.Rules;

namespace PqcReady.Analyzers.Tests;

public class QuantumVulnerableAsymmetricAlgorithmAnalyzerTests
{
    private static Task VerifyAsync(string source, params DiagnosticResult[] expected)
    {
        var test = new CSharpAnalyzerTest<QuantumVulnerableAsymmetricAlgorithmAnalyzer, DefaultVerifier>
        {
            TestCode = source,
            ReferenceAssemblies = ReferenceAssemblies.Net.Net80,
        };
        test.ExpectedDiagnostics.AddRange(expected);
        return test.RunAsync();
    }

    private static DiagnosticResult Pqc001(string algorithm) =>
        new DiagnosticResult(DiagnosticIds.PQC001, Microsoft.CodeAnalysis.DiagnosticSeverity.Warning).WithArguments(algorithm);

    [Fact]
    public Task RsaCreate_Reports() => VerifyAsync(
        """
        using System.Security.Cryptography;
        class C { void M() { var r = {|#0:RSA.Create()|}; } }
        """,
        Pqc001("RSA").WithLocation(0));

    [Fact]
    public Task RsaCreateWithKeySize_Reports() => VerifyAsync(
        """
        using System.Security.Cryptography;
        class C { void M() { var r = {|#0:RSA.Create(2048)|}; } }
        """,
        Pqc001("RSA").WithLocation(0));

    [Fact]
    public Task RsaCryptoServiceProviderConstructor_Reports() => VerifyAsync(
        """
        using System.Security.Cryptography;
        class C { void M() { var r = {|#0:new RSACryptoServiceProvider()|}; } }
        """,
        Pqc001("RSA").WithLocation(0));

    [Fact]
    public Task AesCreate_ReportsNothing() => VerifyAsync(
        """
        using System.Security.Cryptography;
        class C { void M() { var a = Aes.Create(); } }
        """);

    [Fact]
    public Task UserDefinedRsa_ReportsNothing() => VerifyAsync(
        """
        namespace Other { public class RSA { public static RSA Create() => new RSA(); } }
        class C { void M() { var r = Other.RSA.Create(); } }
        """);
}
