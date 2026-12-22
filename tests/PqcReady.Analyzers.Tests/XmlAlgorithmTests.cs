using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>Algorithms that XML signatures and XML encryption select by URI.</summary>
public class XmlAlgorithmTests
{
    private static string Source(string statement) =>
        $$"""
        using System.Security.Cryptography.Xml;
        class C
        {
            const string Own = "http://www.w3.org/2001/04/xmlenc#tripledes-cbc";
            void M(SignedXml signed, Reference reference, EncryptionMethod method, string uri, bool b) { {{statement}} }
        }
        """;

    private static Task Verify<TAnalyzer>(string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new() => VerifyAsync<TAnalyzer>(Source(statement), Net48Xml, expected);

    private static DiagnosticResult At(string id, DiagnosticSeverity severity = DiagnosticSeverity.Hidden) => new DiagnosticResult(id, severity).WithLocation(0);

    [Theory]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncTripleDESUrl|});")]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncDESUrl|});")]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncTripleDESKeyWrapUrl|});")]
    [InlineData("var m = new EncryptionMethod({|#0:\"http://www.w3.org/2001/04/xmlenc#tripledes-cbc\"|});")]
    [InlineData("var m = new EncryptionMethod({|#0:Own|});")]
    [InlineData("method.KeyAlgorithm = {|#0:EncryptedXml.XmlEncTripleDESUrl|};")]
    [InlineData("string u = null; if (b) u = {|#0:EncryptedXml.XmlEncTripleDESUrl|}; var m = new EncryptionMethod(u);")]
    [InlineData("const string U = EncryptedXml.XmlEncDESUrl; var m = new EncryptionMethod({|#0:U|});")]
    public Task ALegacyCipher_IsPqc014Once(string statement) => Verify<LegacyBlockCipherAnalyzer>(statement, At(DiagnosticIds.PQC014));

    [Theory]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncAES128Url|});", 128)]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncAES192Url|});", 192)]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncAES128KeyWrapUrl|});", 128)]
    [InlineData("var m = new EncryptionMethod({|#0:\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"|});", 128)]
    public Task AesBelow256Bits_IsPqc013(string statement, int bits) =>
        Verify<AesKeySizeAnalyzer>(statement, Hidden(DiagnosticIds.PQC013, $"'AES' with {bits}-bit key is below the CNSA 1.0 interim (minimum 256 bits)").WithLocation(0));

    [Theory]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncRSA15Url|});")]
    [InlineData("var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncRSAOAEPUrl|});")]
    [InlineData("signed.SignedInfo.SignatureMethod = {|#0:SignedXml.XmlDsigRSASHA1Url|};")]
    [InlineData("signed.SignedInfo.SignatureMethod = {|#0:SignedXml.XmlDsigDSAUrl|};")]
    [InlineData("signed.SignedInfo.SignatureMethod = {|#0:\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384\"|};")]
    public Task APublicKeyAlgorithm_IsPqc001(string statement) =>
        Verify<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement, At(DiagnosticIds.PQC001, DiagnosticSeverity.Warning));

    [Theory]
    [InlineData("reference.DigestMethod = {|#0:SignedXml.XmlDsigSHA1Url|};", "SHA-1", 160)]
    [InlineData("reference.DigestMethod = {|#0:SignedXml.XmlDsigSHA256Url|};", "SHA-2", 256)]
    [InlineData("var r = new Reference { DigestMethod = {|#0:SignedXml.XmlDsigSHA1Url|} };", "SHA-1", 160)]
    [InlineData("signed.SignedInfo.SignatureMethod = {|#0:SignedXml.XmlDsigRSASHA256Url|};", "SHA-2", 256)]
    [InlineData("signed.SignedInfo.SignatureMethod = {|#0:SignedXml.XmlDsigHMACSHA1Url|};", "SHA-1", 160)]
    public Task ADigestBelow384Bits_IsPqc011(string statement, string algorithm, int bits) =>
        Verify<HashStrengthAnalyzer>(statement, Hidden(DiagnosticIds.PQC011, $"'{algorithm}' with {bits}-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    // Code that checks which algorithm a document uses does not select one.
    [Theory]
    [InlineData("if (method.KeyAlgorithm == EncryptedXml.XmlEncTripleDESUrl) { }")]
    [InlineData("if (uri != EncryptedXml.XmlEncDESUrl) { }")]
    [InlineData("if (uri.Equals(EncryptedXml.XmlEncDESUrl)) { }")]
    [InlineData("if (string.Equals(uri, EncryptedXml.XmlEncDESUrl, System.StringComparison.Ordinal)) { }")]
    [InlineData("switch (uri) { case EncryptedXml.XmlEncDESUrl: break; }")]
    [InlineData("if (uri is EncryptedXml.XmlEncDESUrl) { }")]
    [InlineData("var n = nameof(EncryptedXml.XmlEncDESUrl);")]
    [InlineData("var m = new EncryptionMethod(EncryptedXml.XmlEncAES256Url);")]
    [InlineData("var m = new EncryptionMethod(uri);")]
    [InlineData("var s = \"http://www.w3.org/2001/04/xmlenc#tripledes-cbc\";")]
    public Task AComparisonAStrongOrAnUnusedName_ReportsNothing(string statement) => Verify<LegacyBlockCipherAnalyzer>(statement);

    [Theory]
    [InlineData("var m = new EncryptionMethod(EncryptedXml.XmlEncAES256Url);")]
    [InlineData("var m = new EncryptionMethod(EncryptedXml.XmlEncAES256KeyWrapUrl);")]
    public Task Aes256_ReportsNothing(string statement) => Verify<AesKeySizeAnalyzer>(statement);

    [Theory]
    [InlineData("reference.DigestMethod = SignedXml.XmlDsigSHA384Url;")]
    [InlineData("signed.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA512Url;")]
    [InlineData("signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;")]
    public Task AStrongDigestOrATransform_ReportsNothing(string statement) => Verify<HashStrengthAnalyzer>(statement);

    // Every algorithm constant of the two types is either in the table or named here as something else.
    [Fact]
    public async Task EveryFrameworkAlgorithmConstant_IsKnown()
    {
        var compilation = Microsoft.CodeAnalysis.CSharp.CSharpCompilation.Create(
            "Xml", references: await Net48Xml.ResolveAsync(LanguageNames.CSharp, CancellationToken.None));

        var unknown = new[] { "SignedXml", "EncryptedXml" }
            .SelectMany(type => compilation.GetTypeByMetadataName("System.Security.Cryptography.Xml." + type)!.GetMembers().OfType<IFieldSymbol>())
            .Where(field => field is { IsConst: true, ConstantValue: string uri } && uri.Contains('#') && Catalog.XmlAlgorithmTable.Instance.Find(uri).Count == 0)
            .Select(field => field.Name)
            .ToHashSet();

        // Transforms, namespaces and element types are not algorithms; AES-256, SHA-384 and SHA-512 are approved.
        string[] expected = ["Transform", "Namespace", "XmlEncElement", "XmlEncEncryptedKeyUrl", "Canonicalization", "AES256", "XmlDsigSHA384Url", "XmlDsigSHA512Url", "XmlEncSHA512Url"];
        unknown.RemoveWhere(name => expected.Any(part => name.Contains(part, StringComparison.Ordinal)));
        Assert.Empty(unknown);
    }
}
