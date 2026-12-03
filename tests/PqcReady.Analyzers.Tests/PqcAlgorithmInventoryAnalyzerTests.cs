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
    [InlineData("var r = MLDsa.IsSupported;")]
    [InlineData("var r = MLDsaAlgorithm.MLDsa87;")]
    [InlineData("var r = dsa.SignData(bytes);")]
    [InlineData("var r = RSA.Create(3072);")]
    public Task OtherApis_ReportNothing(string statement) => Verify(statement);
}
