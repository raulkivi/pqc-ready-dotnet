using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;
using P = PqcReady.Core.DiagnosticProperties;

namespace PqcReady.Analyzers.Tests;

public class RuntimeAlgorithmNameAnalyzerTests
{
    private const string Usings = "using System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n";
    private const string Message = "Algorithm name is not a compile-time constant; the algorithm cannot be classified";

    private static Task Verify(string body, params DiagnosticResult[] expected) =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            Usings + "class C { static readonly string Field = \"RSA\"; void M(string name, RSA rsa, byte[] data) { " + body + " } }",
            expected);

    private static DiagnosticResult Runtime() => Info(DiagnosticIds.PQC005).WithLocation(0).WithMessage(Message);

    [Theory]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(name)|};")]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(name, 1)|};")]
    [InlineData("var r = {|#0:AsymmetricAlgorithm.Create(name)|};")]
    [InlineData("var r = {|#0:HashAlgorithm.Create(name)|};")]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(Field)|};")]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(\"R\" + name)|};")]
    [InlineData("var r = rsa.SignData(data, {|#0:new HashAlgorithmName(name)|}, RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = new CertificateRequest(\"CN=x\", rsa, {|#0:new HashAlgorithmName(name)|}, RSASignaturePadding.Pkcs1);")]
    public Task NonConstantName_Reports(string body) => Verify(body, Runtime());

    [Theory]
    [InlineData("var r = CryptoConfig.CreateFromName(\"RSA\");")]
    [InlineData("var r = CryptoConfig.CreateFromName(\"NoSuchAlgorithm\");")]
    [InlineData("var r = CryptoConfig.CreateFromName(\"AES\");")]
    [InlineData("var r = AsymmetricAlgorithm.Create(\"RSA\");")]
    [InlineData("const string local = \"SHA1\"; var r = HashAlgorithm.Create(local);")]
    [InlineData("var r = rsa.SignData(data, new HashAlgorithmName(\"SHA256\"), RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = new HashAlgorithmName(name);")]
    [InlineData("var r = RSA.Create();")]
    public Task ConstantNameOrOtherCall_ReportsNothing(string body) => Verify(body);

    [Fact]
    public async Task Diagnostic_carries_the_unknown_classification_and_no_algorithm()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync<RuntimeAlgorithmNameAnalyzer>(
            Usings + "class C { void M(string n) { CryptoConfig.CreateFromName(n); } }", Net80);
        var properties = diagnostics.Single(d => d.Id == RuleIds.PQC005).Properties;

        Assert.Equal(nameof(Classification.Unknown), properties[P.Classification]);
        Assert.False(properties.ContainsKey(P.Algorithm));
    }
}
