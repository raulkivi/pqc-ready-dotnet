using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class DsaAnalyzerTests
{
    // The full text is pinned here because the descriptor formats only "{0}".
    internal const string Text =
        "'DSA' is quantum-vulnerable (CNSS Policy 15 / CNSA 2.0 not approved; no NIST IR 8547 transition date; mitigate immediately per the USG follow-up joint statement of 2026-12-30)";

    private static DiagnosticResult At(int location = 0) =>
        new DiagnosticResult(DiagnosticIds.PQC007, DiagnosticSeverity.Error).WithArguments(Text).WithLocation(location);

    private static Task VerifyUseAsync(string usings, string expression, ReferenceAssemblies references) =>
        VerifyAsync<DsaAnalyzer>(
            $$"""
            {{usings}}
            class C { void M() { var r = {|#0:{{expression}}|}; } }
            """,
            references,
            At());

    [Theory]
    [InlineData("DSA.Create()")]
    [InlineData("DSA.Create(2048)")]
    [InlineData("new DSACryptoServiceProvider()")]
    [InlineData("new DSACng()")]
    [InlineData("new DSAOpenSsl()")]
    [InlineData("CryptoConfig.CreateFromName(\"DSA\")")]
    [InlineData("CryptoConfig.CreateFromName(\"System.Security.Cryptography.DSA\")")]
    public Task Bcl_Reports(string expression) =>
        VerifyUseAsync("using System.Security.Cryptography;", expression, Net80);

    [Theory]
    [InlineData("new DsaKeyPairGenerator()")]
    [InlineData("new DsaSigner()")]
    [InlineData("SignerUtilities.GetSigner(\"SHA256withDSA\")")]
    [InlineData("SignerUtilities.GetSigner(\"DSA\")")]
    [InlineData("SignerUtilities.GetSigner(\"1.2.840.10040.4.3\")")]
    [InlineData("GeneratorUtilities.GetKeyPairGenerator(\"DSA\")")]
    public Task BouncyCastle_Reports(string expression) =>
        VerifyUseAsync(
            """
            using Org.BouncyCastle.Crypto.Generators;
            using Org.BouncyCastle.Crypto.Signers;
            using Org.BouncyCastle.Security;
            """,
            expression,
            BouncyCastle);

    [Theory]
    [InlineData("SignedXml.XmlDsigDSAUrl")]
    [InlineData("\"http://www.w3.org/2000/09/xmldsig#dsa-sha1\"")]
    public Task XmlSignatureMethod_Reports(string uri) => VerifyAsync<DsaAnalyzer>(
        $$"""
        using System.Security.Cryptography.Xml;
        class C { void M(SignedXml signed) { signed.SignedInfo.SignatureMethod = {|#0:{{uri}}|}; } }
        """,
        Net48Xml,
        At());

    [Theory]
    [InlineData("RSA.Create()")]
    [InlineData("ECDsa.Create()")]
    public Task OtherSignatureAlgorithms_ReportNothing(string expression) => VerifyAsync<DsaAnalyzer>(
        $$"""
        using System.Security.Cryptography;
        class C { void M() { var r = {{expression}}; } }
        """);

    // DSA has one rule: PQC001 must not report it as well.
    [Fact]
    public async Task Dsa_IsReportedOnceAsPqc007()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync(
            "using System.Security.Cryptography;\nclass C { void M() { var d = DSA.Create(); var e = ECDsa.Create(); } }",
            Net80,
            new QuantumVulnerableAsymmetricAlgorithmAnalyzer(),
            new DsaAnalyzer());

        Assert.Equal(
            new[] { $"{RuleIds.PQC001} ECDSA", $"{RuleIds.PQC007} DSA" },
            diagnostics.Select(d => $"{d.Id} {d.Properties[DiagnosticProperties.Algorithm]}").Order().ToArray());
    }

    [Fact]
    public Task Pqc001Suppression_DoesNotCoverDsa() => VerifyAsync<DsaAnalyzer>(
        """
        using System.Security.Cryptography;
        class C
        {
            void M()
            {
        #pragma warning disable PQC001
                var d = {|#0:DSA.Create()|};
        #pragma warning restore PQC001
            }
        }
        """,
        Net80,
        At());
}
