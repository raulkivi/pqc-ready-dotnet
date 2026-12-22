using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Catalog;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>WCF algorithm suites selected in code through the static properties of <c>SecurityAlgorithmSuite</c>.</summary>
public class WcfAlgorithmSuiteTests
{
    private const string SuiteType = "System.ServiceModel.Security.SecurityAlgorithmSuite";

    private static string Source(string statement) =>
        $$"""
        using System.Collections.Generic;
        using System.ServiceModel;
        using System.ServiceModel.Channels;
        using System.ServiceModel.Security;
        class C
        {
            static void Use(SecurityAlgorithmSuite suite) { }
            void M(WSHttpBinding binding, SecurityBindingElement element, SecurityAlgorithmSuite suite, List<SecurityAlgorithmSuite> list, bool b) { {{statement}} }
        }
        """;

    private static Task Verify<TAnalyzer>(string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() => VerifyAsync<TAnalyzer>(Source(statement), Net48ServiceModel, expected);

    private static DiagnosticResult At(string id, DiagnosticSeverity severity = DiagnosticSeverity.Hidden, int location = 0) =>
        new DiagnosticResult(id, severity).WithLocation(location);

    [Theory]
    [InlineData("binding.Security.Message.AlgorithmSuite = {|#0:SecurityAlgorithmSuite.TripleDes|};")]
    [InlineData("element.DefaultAlgorithmSuite = {|#0:SecurityAlgorithmSuite.TripleDesRsa15|};")]
    [InlineData("Use({|#0:SecurityAlgorithmSuite.TripleDesSha256|});")]
    [InlineData("var s = {|#0:SecurityAlgorithmSuite.TripleDesSha256Rsa15|};")]
    [InlineData("suite = b ? {|#0:SecurityAlgorithmSuite.TripleDes|} : SecurityAlgorithmSuite.Basic256;")]
    [InlineData("suite = suite ?? {|#0:SecurityAlgorithmSuite.TripleDes|};")]
    [InlineData("list.Add({|#0:SecurityAlgorithmSuite.TripleDes|});")]
    [InlineData("SecurityAlgorithmSuite F() => {|#0:SecurityAlgorithmSuite.TripleDes|};")]
    [InlineData("SecurityAlgorithmSuite F() { return {|#0:SecurityAlgorithmSuite.TripleDes|}; }")]
    [InlineData("var e = new TransportSecurityBindingElement { DefaultAlgorithmSuite = {|#0:SecurityAlgorithmSuite.TripleDes|} };")]
    public Task ATripleDesSuite_IsPqc014Once(string statement) => Verify<LegacyBlockCipherAnalyzer>(statement, At(DiagnosticIds.PQC014));

    [Fact]
    public Task ASuiteInAField_IsReportedAtTheField() =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(
            """
            using System.ServiceModel;
            using System.ServiceModel.Security;
            class C
            {
                static readonly SecurityAlgorithmSuite Suite = {|#0:SecurityAlgorithmSuite.TripleDes|};
                void M(WSHttpBinding binding) { binding.Security.Message.AlgorithmSuite = Suite; }
            }
            """,
            Net48ServiceModel,
            At(DiagnosticIds.PQC014));

    [Theory]
    [InlineData("Basic128", 128)]
    [InlineData("Basic128Sha256Rsa15", 128)]
    [InlineData("Basic192", 192)]
    [InlineData("Basic192Sha256", 192)]
    public Task AnAesSuiteBelow256Bits_IsPqc013(string suite, int bits) =>
        Verify<AesKeySizeAnalyzer>(
            $"binding.Security.Message.AlgorithmSuite = {{|#0:SecurityAlgorithmSuite.{suite}|}};",
            Hidden(DiagnosticIds.PQC013, $"'AES' with {bits}-bit key is below the CNSA 1.0 interim (minimum 256 bits)").WithLocation(0));

    [Theory]
    [InlineData("Default", "SHA-1", 160)]
    [InlineData("Basic256", "SHA-1", 160)]
    [InlineData("TripleDesRsa15", "SHA-1", 160)]
    [InlineData("Basic256Sha256", "SHA-2", 256)]
    [InlineData("Basic128Sha256Rsa15", "SHA-2", 256)]
    public Task ASuiteDigest_IsPqc011(string suite, string algorithm, int bits) =>
        Verify<HashStrengthAnalyzer>(
            $"element.DefaultAlgorithmSuite = {{|#0:SecurityAlgorithmSuite.{suite}|}};",
            Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    [Theory]
    [InlineData("Default", "RSA-KeyTransport")]
    [InlineData("Basic256Sha256", "RSA-KeyTransport")]
    [InlineData("Basic256Rsa15", "RSA")]
    [InlineData("TripleDesSha256Rsa15", "RSA")]
    public Task ASuiteKeyTransport_IsPqc001(string suite, string algorithm) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            $"Use({{|#0:SecurityAlgorithmSuite.{suite}|}});",
            Warning(DiagnosticIds.PQC001, Classifier.Classify(new AlgorithmUse(algorithm)).Single().Message).WithLocation(0));

    [Theory]
    [InlineData("SecurityAlgorithmSuite.Default")]
    [InlineData("SecurityAlgorithmSuite.Basic256")]
    [InlineData("SecurityAlgorithmSuite.Basic256Sha256Rsa15")]
    [InlineData("suite")]
    public async Task ASuiteWithAes256OrAnUnknownSuite_HasNoCipherFinding(string value)
    {
        await Verify<AesKeySizeAnalyzer>($"binding.Security.Message.AlgorithmSuite = {value};");
        await Verify<LegacyBlockCipherAnalyzer>($"binding.Security.Message.AlgorithmSuite = {value};");
    }

    // Every suite uses RSA, so PQC001 stays silent only because nothing is selected.
    [Theory]
    [InlineData("if (suite == SecurityAlgorithmSuite.Basic128) { }")]
    [InlineData("if (SecurityAlgorithmSuite.Basic128 != suite) { }")]
    [InlineData("if (suite.Equals(SecurityAlgorithmSuite.Basic128)) { }")]
    [InlineData("if (SecurityAlgorithmSuite.Basic128.Equals(suite)) { }")]
    [InlineData("if (Equals(suite, SecurityAlgorithmSuite.Basic128)) { }")]
    [InlineData("if (ReferenceEquals(suite, SecurityAlgorithmSuite.Basic128)) { }")]
    [InlineData("if (list.Contains(SecurityAlgorithmSuite.Basic128)) { }")]
    [InlineData("var a = SecurityAlgorithmSuite.Basic256.DefaultEncryptionAlgorithm;")]
    [InlineData("var a = SecurityAlgorithmSuite.Basic256?.DefaultEncryptionAlgorithm;")]
    [InlineData("var a = SecurityAlgorithmSuite.Basic256.IsSymmetricKeyLengthSupported(256);")]
    [InlineData("var n = nameof(SecurityAlgorithmSuite.Basic128);")]
    [InlineData("var t = $\"{SecurityAlgorithmSuite.Basic128}\";")]
    public Task AComparisonOrAMemberOfASuite_ReportsNothing(string statement) => Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement);

    [Fact]
    public Task VisualBasic_ReportsTheSelectionAndNotTheComparison() =>
        VisualBasicAnalyzerVerifier.VerifyAsync<LegacyBlockCipherAnalyzer>(
            """
            Imports System.ServiceModel
            Imports System.ServiceModel.Security
            Class C
                Function M(binding As WSHttpBinding, suite As SecurityAlgorithmSuite) As SecurityAlgorithmSuite
                    If suite Is SecurityAlgorithmSuite.TripleDes Then binding.Security.Message.AlgorithmSuite = {|#0:SecurityAlgorithmSuite.TripleDes|}
                    Return {|#1:SecurityAlgorithmSuite.TripleDesRsa15|}
                End Function
            End Class
            """,
            Net48ServiceModel,
            At(DiagnosticIds.PQC014),
            At(DiagnosticIds.PQC014, location: 1));

    [Fact]
    public async Task EveryPublicStaticProperty_IsASuiteInTheTable()
    {
        var compilation = CSharpCompilation.Create(
            "Wcf", references: await Net48ServiceModel.ResolveAsync(LanguageNames.CSharp, CancellationToken.None));
        var properties = compilation.GetTypeByMetadataName(SuiteType)!.GetMembers().OfType<IPropertySymbol>()
            .Where(property => property is { IsStatic: true, DeclaredAccessibility: Accessibility.Public })
            .Select(property => property.Name)
            .ToList();

        Assert.NotEmpty(properties);
        Assert.Equal(properties.Order(), WcfAlgorithmSuites.All.Select(suite => suite.Name).Order());

        var names = ApiCatalog.Rows.Single(row => row.Type == SuiteType).Names!;
        Assert.All(properties, property => Assert.Equal(3, names.Find(property).Count));
    }
}
