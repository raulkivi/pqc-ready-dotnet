using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class PqcAlgorithmInventoryAnalyzerTests
{
    private static Task Verify(string statement, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<PqcAlgorithmInventoryAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB5006
            using System.Security.Cryptography;
            class C { void M(MLDsa dsa, byte[] bytes) { {{statement}} } }
            """,
            Net100,
            expected);

    private static Microsoft.CodeAnalysis.Testing.DiagnosticResult Inventory(string algorithm) =>
        Hidden(DiagnosticIds.PQC020, $"'{algorithm}' is a post-quantum algorithm (inventory)").WithLocation(0);

    public static TheoryData<string, string> Apis() => new()
    {
        { "var r = {|#0:MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87)|};", "ML-DSA" },
        { "var r = {|#0:MLDsa.ImportSubjectPublicKeyInfo(bytes)|};", "ML-DSA" },
        { "var r = {|#0:MLDsa.ImportPkcs8PrivateKey(bytes)|};", "ML-DSA" },
        { "var r = {|#0:MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa87, bytes)|};", "ML-DSA" },
        { "var r = {|#0:MLDsa.ImportFromPem(\"x\")|};", "ML-DSA" },
        { "var r = {|#0:MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)|};", "ML-KEM" },
        { "var r = {|#0:MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, bytes)|};", "ML-KEM" },
        { "var r = {|#0:SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s)|};", "SLH-DSA" },
        { "var r = {|#0:CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256)|};", "ML-DSA" },
        { "var r = {|#0:CompositeMLDsa.ImportSubjectPublicKeyInfo(bytes)|};", "ML-DSA" },
    };

    [Theory, MemberData(nameof(Apis))]
    public Task PqcFactory_ReportsInventory(string statement, string algorithm) =>
        Verify(statement, Inventory(algorithm));

    [Theory]
    [InlineData("SlhDsaSha2_128s", "SLH-DSA-SHA2-128s")]
    [InlineData("SlhDsaSha2_256f", "SLH-DSA-SHA2-256f")]
    [InlineData("SlhDsaShake128s", "SLH-DSA-SHAKE-128s")]
    [InlineData("SlhDsaShake256f", "SLH-DSA-SHAKE-256f")]
    public async Task SlhDsaParameterSet_UsesFips205Name(string property, string expected)
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync<PqcAlgorithmInventoryAnalyzer>(
            $"#pragma warning disable SYSLIB5006\nusing System.Security.Cryptography;\nclass C {{ void M() {{ var r = SlhDsa.GenerateKey(SlhDsaAlgorithm.{property}); }} }}",
            Net100);
        Assert.Equal(expected, diagnostics.Single().Properties[PqcReady.Core.DiagnosticProperties.ParameterSet]);
    }

    [Theory]
    [InlineData("var r = MLDsa.IsSupported;")]
    [InlineData("var r = MLDsaAlgorithm.MLDsa87;")]
    [InlineData("var r = dsa.SignData(bytes);")]
    [InlineData("var r = RSA.Create(3072);")]
    public Task OtherApis_ReportNothing(string statement) => Verify(statement);
}
