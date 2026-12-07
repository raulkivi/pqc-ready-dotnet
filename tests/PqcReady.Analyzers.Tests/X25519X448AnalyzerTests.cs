using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class X25519X448AnalyzerTests
{
    internal static string Text(string algorithm) =>
        $"'{algorithm}' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; listed in NSA PP-26-4956 action 1)";

    /// <summary>One statement with the expected location marked as <c>{|#0:...|}</c>, and the algorithm it names.</summary>
    private static readonly (string Statement, string Algorithm)[] Uses =
    {
        ("var r = {|#0:KeyAgreementAlgorithm.X25519|};", "X25519"),
        ("var r = {|#0:new X25519()|};", "X25519"),
        ("var k = Key.Create({|#0:KeyAgreementAlgorithm.X25519|});", "X25519"),
        ("var r = {|#0:new X25519Agreement()|};", "X25519"),
        ("var r = {|#0:new X448Agreement()|};", "X448"),
        ("var r = {|#0:new X25519KeyPairGenerator()|};", "X25519"),
        ("var r = {|#0:new X448KeyPairGenerator()|};", "X448"),
        ("var r = {|#0:Chaos.NaCl.MontgomeryCurve25519.GetPublicKey(new byte[32])|};", "X25519"),
        ("var r = {|#0:Chaos.NaCl.MontgomeryCurve25519.KeyExchange(new byte[32], new byte[32])|};", "X25519"),
    };

    public static TheoryData<string, string> Apis()
    {
        var data = new TheoryData<string, string>();
        foreach (var (statement, algorithm) in Uses)
        {
            data.Add(statement, algorithm);
        }

        return data;
    }

    public static TheoryData<string> UnmarkedApis()
    {
        var data = new TheoryData<string>();
        foreach (var (statement, _) in Uses)
        {
            data.Add(statement.Replace("{|#0:", string.Empty).Replace("|}", string.Empty));
        }

        return data;
    }

    private static string Source(string statement) => $$"""
        using NSec.Cryptography;
        using Org.BouncyCastle.Crypto.Agreement;
        using Org.BouncyCastle.Crypto.Generators;
        class C { void M() { {{statement}} } }
        """;

    [Theory, MemberData(nameof(Apis))]
    public Task X25519X448Api_Reports(string statement, string algorithm) =>
        VerifyAsync<X25519X448Analyzer>(
            Source(statement),
            EdDsaPackages,
            Warning(DiagnosticIds.PQC006, Text(algorithm)).WithLocation(0));

    // Not the ECDH row: that row would add the IR 8547 Table 4 dates under PQC001 and the curve rule PQC012.
    [Theory, MemberData(nameof(UnmarkedApis))]
    public Task X25519X448Api_IsNotPqc001(string statement) =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(Source(statement), EdDsaPackages);

    [Theory, MemberData(nameof(UnmarkedApis))]
    public Task X25519X448Api_IsNotPqc012(string statement) =>
        VerifyAsync<EccCurveAnalyzer>(Source(statement), EdDsaPackages);

    [Theory, MemberData(nameof(UnmarkedApis))]
    public Task X25519X448Api_IsNotPqc003(string statement) =>
        VerifyAsync<EdDsaAnalyzer>(Source(statement), EdDsaPackages);

    [Fact]
    public Task EcdhCreate_ReportsNothing() => VerifyAsync<X25519X448Analyzer>(
        """
        using System.Security.Cryptography;
        class C { void M() { var r = ECDiffieHellman.Create(); } }
        """);

    [Fact]
    public Task BouncyCastleEcdhAgreement_ReportsNothing() => VerifyAsync<X25519X448Analyzer>(
        Source("var r = new ECDHBasicAgreement();"),
        EdDsaPackages);

    [Fact]
    public Task EdDsaApi_ReportsNothing() => VerifyAsync<X25519X448Analyzer>(
        Source("var r = new Ed25519KeyPairGenerator(); var s = SignatureAlgorithm.Ed25519;"),
        EdDsaPackages);
}
