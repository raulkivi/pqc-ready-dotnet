using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class PqcParameterSetAnalyzerTests
{
    private static Task Verify(string statement, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<PqcParameterSetAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB5006
            using System.Security.Cryptography;
            class C { void M(byte[] bytes) { {{statement}} } }
            """,
            Net100,
            expected);

    private static Microsoft.CodeAnalysis.Testing.DiagnosticResult Below(string set, string required) =>
        Warning(DiagnosticIds.PQC021, $"'{set}' is below the CNSA 2.0 parameter set ({required})").WithLocation(0);

    public static TheoryData<string, string, string> BelowSets() => new()
    {
        { "var r = MLDsa.GenerateKey({|#0:MLDsaAlgorithm.MLDsa44|});", "ML-DSA-44", "ML-DSA-87" },
        { "var r = MLDsa.GenerateKey({|#0:MLDsaAlgorithm.MLDsa65|});", "ML-DSA-65", "ML-DSA-87" },
        { "var r = MLDsa.ImportMLDsaPublicKey({|#0:MLDsaAlgorithm.MLDsa44|}, bytes);", "ML-DSA-44", "ML-DSA-87" },
        { "var r = MLKem.GenerateKey({|#0:MLKemAlgorithm.MLKem512|});", "ML-KEM-512", "ML-KEM-1024" },
        { "var r = MLKem.GenerateKey({|#0:MLKemAlgorithm.MLKem768|});", "ML-KEM-768", "ML-KEM-1024" },
        { "var r = MLKem.ImportEncapsulationKey({|#0:MLKemAlgorithm.MLKem512|}, bytes);", "ML-KEM-512", "ML-KEM-1024" },
        { "var r = MLKem.GenerateKey(algorithm: {|#0:MLKemAlgorithm.MLKem512|});", "ML-KEM-512", "ML-KEM-1024" },
    };

    [Theory, MemberData(nameof(BelowSets))]
    public Task ParameterSetBelowCnsa2_ReportsAtArgument(string statement, string set, string required) =>
        Verify(statement, Below(set, required));

    [Theory]
    [InlineData("var r = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);")]
    [InlineData("var r = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);")]
    [InlineData("var r = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);")]
    [InlineData("var r = MLDsaAlgorithm.MLDsa44;")]
    [InlineData("var r = MLDsa.GenerateKey(Runtime);")]
    [InlineData("Other.Use(MLDsaAlgorithm.MLDsa44);")]
    public Task StrongestRuntimeOrUnrelated_ReportsNothing(string statement) =>
        VerifyAsync<PqcParameterSetAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB5006
            using System.Security.Cryptography;
            static class Other { public static void Use(MLDsaAlgorithm a) { } }
            class C { static MLDsaAlgorithm Runtime = MLDsaAlgorithm.MLDsa87; void M() { {{statement}} } }
            """,
            Net100);
}
