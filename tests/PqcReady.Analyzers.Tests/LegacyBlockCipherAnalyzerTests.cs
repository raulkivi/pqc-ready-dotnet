using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class LegacyBlockCipherAnalyzerTests
{
    internal const string Text = "'3DES' is not listed in CNSA 1.0 or 2.0 (AES-256 is)";
    private const string SingleText = "'DES' is not listed in CNSA 1.0 or 2.0 (AES-256 is)";

    private const string Rc2Text = "'RC2' is not listed in CNSA 1.0 or 2.0 (AES-256 is)";

    private static string Source(string statement) =>
        $$"""
        #pragma warning disable SYSLIB0021, SYSLIB0045
        using System.Security.Cryptography;
        class C { void M(string name) { {{statement}} } }
        """;

    [Theory]
    [InlineData("var d = {|#0:TripleDES.Create()|};")]
    [InlineData("var d = {|#0:new TripleDESCryptoServiceProvider()|};")]
    [InlineData("var d = {|#0:new TripleDESCng()|};")]
    [InlineData("var d = {|#0:new TripleDESCryptoServiceProvider { KeySize = 128 }|};")]
    [InlineData("var d = {|#0:CryptoConfig.CreateFromName(\"3DES\")|};")]
    [InlineData("var d = {|#0:CryptoConfig.CreateFromName(\"TripleDES\")|};")]
    [InlineData("var d = {|#0:CryptoConfig.CreateFromName(\"Triple DES\")|};")]
    [InlineData("var d = {|#0:CryptoConfig.CreateFromName(\"System.Security.Cryptography.TripleDES\")|};")]
    [InlineData("var d = {|#0:SymmetricAlgorithm.Create(\"TripleDES\")|};")]
    public Task TripleDes_Reports(string statement) =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Source(statement), Hidden(DiagnosticIds.PQC014, Text).WithLocation(0));

    [Theory]
    [InlineData("var d = {|#0:DES.Create()|};")]
    [InlineData("var d = {|#0:new DESCryptoServiceProvider()|};")]
    [InlineData("var d = {|#0:SymmetricAlgorithm.Create(\"DES\")|};")]
    [InlineData("var d = {|#0:CryptoConfig.CreateFromName(\"System.Security.Cryptography.DES\")|};")]
    public Task Des_Reports(string statement) =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Source(statement), Hidden(DiagnosticIds.PQC014, SingleText).WithLocation(0));

    [Theory]
    [InlineData("var d = {|#0:RC2.Create()|};")]
    [InlineData("var d = {|#0:new RC2CryptoServiceProvider()|};")]
    [InlineData("var d = {|#0:SymmetricAlgorithm.Create(\"RC2\")|};")]
    [InlineData("var d = {|#0:CryptoConfig.CreateFromName(\"System.Security.Cryptography.RC2\")|};")]
    public Task Rc2_Reports(string statement) =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Source(statement), Hidden(DiagnosticIds.PQC014, Rc2Text).WithLocation(0));

    private static string BouncyCastleSource(string statement) =>
        $$"""
        using Org.BouncyCastle.Crypto.Engines;
        using Org.BouncyCastle.Crypto.Generators;
        using Org.BouncyCastle.Security;
        class C { void M() { {{statement}} } }
        """;

    [Theory]
    [InlineData("var r = {|#0:new DesEngine()|};", SingleText)]
    [InlineData("var r = {|#0:new DesKeyGenerator()|};", SingleText)]
    [InlineData("var r = {|#0:new RC2Engine()|};", Rc2Text)]
    [InlineData("var r = {|#0:new RC2WrapEngine()|};", Rc2Text)]
    [InlineData("var r = {|#0:CipherUtilities.GetCipher(\"RC2/CBC/PKCS7Padding\")|};", Rc2Text)]
    [InlineData("var r = {|#0:GeneratorUtilities.GetKeyGenerator(\"RC2\")|};", Rc2Text)]
    [InlineData("var r = {|#0:CipherUtilities.GetCipher(\"DES/CBC/PKCS7Padding\")|};", SingleText)]
    [InlineData("var r = {|#0:CipherUtilities.GetCipher(\"1.3.14.3.2.7\")|};", SingleText)]
    [InlineData("var r = {|#0:GeneratorUtilities.GetKeyGenerator(\"DES\")|};", SingleText)]
    [InlineData("var r = {|#0:new DesEdeEngine()|};", Text)]
    [InlineData("var r = {|#0:new DesEdeWrapEngine()|};", Text)]
    [InlineData("var r = {|#0:new DesEdeKeyGenerator()|};", Text)]
    [InlineData("var r = {|#0:CipherUtilities.GetCipher(\"DESede/CBC/PKCS7Padding\")|};", Text)]
    [InlineData("var r = {|#0:CipherUtilities.GetCipher(\"1.2.840.113549.3.7\")|};", Text)]
    [InlineData("var r = {|#0:GeneratorUtilities.GetKeyGenerator(\"DESEDE3\")|};", Text)]
    [InlineData("var r = {|#0:WrapperUtilities.GetWrapper(\"DESEDEWRAP\")|};", Text)]
    public async Task BouncyCastle_Reports(string statement, string text)
    {
        var expected = Hidden(DiagnosticIds.PQC014, text).WithLocation(0);
        await VerifyAsync<LegacyBlockCipherAnalyzer>(BouncyCastleSource(statement), BouncyCastle, expected);
        await VerifyAsync<LegacyBlockCipherAnalyzer>(BouncyCastleSource(statement), BouncyCastle1, expected);
    }

    [Fact]
    public Task TripleDesOnNetFramework_Reports() =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(
            Source("var d = {|#0:new TripleDESCryptoServiceProvider()|};"),
            Net48,
            Hidden(DiagnosticIds.PQC014, Text).WithLocation(0));

    [Theory]
    [InlineData("var a = Aes.Create();")]
    [InlineData("var a = SymmetricAlgorithm.Create(\"AES\");")]
    [InlineData("var a = SymmetricAlgorithm.Create(name);")]
    [InlineData("var weak = TripleDES.IsWeakKey(new byte[24]);")]
    public Task OtherCiphersOrNoInstance_ReportsNothing(string statement) =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Source(statement));

    [Fact]
    public Task SymmetricAlgorithmNamedAtRunTime_IsPqc005() =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            Source("var a = {|#0:SymmetricAlgorithm.Create(name)|};"),
            Info(DiagnosticIds.PQC005).WithLocation(0));
}
