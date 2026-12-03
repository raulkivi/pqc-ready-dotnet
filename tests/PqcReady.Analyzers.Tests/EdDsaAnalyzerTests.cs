using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class EdDsaAnalyzerTests
{
    /// <summary>Source for one statement with the expected location marked as <c>{|#0:...|}</c>.</summary>
    public static TheoryData<string> Apis() => new()
    {
        "var r = {|#0:SignatureAlgorithm.Ed25519|};",
        "var r = {|#0:new Ed25519()|};",
        "var k = Key.Create({|#0:SignatureAlgorithm.Ed25519|});",
        "var r = {|#0:new Ed25519KeyPairGenerator()|};",
        "var r = {|#0:new Ed448KeyPairGenerator()|};",
        "var r = {|#0:new Ed25519Signer()|};",
        "var r = {|#0:new Ed448Signer(null)|};",
        "var r = {|#0:new Ed25519phSigner(null)|};",
        "var r = {|#0:new Ed25519ctxSigner(null)|};",
        "var r = {|#0:Chaos.NaCl.Ed25519.PublicKeyFromSeed(new byte[32])|};",
    };

    [Theory, MemberData(nameof(Apis))]
    public Task EdDsaApi_Reports(string statement) =>
        VerifyAsync<EdDsaAnalyzer>(
            $$"""
            using NSec.Cryptography;
            using Org.BouncyCastle.Crypto.Generators;
            using Org.BouncyCastle.Crypto.Signers;
            class C { void M() { {{statement}} } }
            """,
            EdDsaPackages,
            Warning(DiagnosticIds.PQC003, "'EdDSA' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; NIST IR 8547: deprecated after 2030, disallowed after 2035)").WithLocation(0));

    [Fact]
    public Task EcdsaCreate_ReportsNothing() => VerifyAsync<EdDsaAnalyzer>(
        """
        using System.Security.Cryptography;
        class C { void M() { var r = ECDsa.Create(); } }
        """);

    [Fact]
    public Task OtherNSecAlgorithm_ReportsNothing() => VerifyAsync<EdDsaAnalyzer>(
        """
        using NSec.Cryptography;
        class C { void M() { var r = SignatureAlgorithm.Ed25519ph; } }
        """,
        EdDsaPackages);
}
