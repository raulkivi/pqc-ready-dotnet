using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class TripleDesAnalyzerTests
{
    internal const string Text = "'3DES' is not listed in CNSA 1.0 or 2.0 (AES-256 is)";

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
        VerifyAsync<TripleDesAnalyzer>(Source(statement), Hidden(DiagnosticIds.PQC014, Text).WithLocation(0));

    [Fact]
    public Task TripleDesOnNetFramework_Reports() =>
        VerifyAsync<TripleDesAnalyzer>(
            Source("var d = {|#0:new TripleDESCryptoServiceProvider()|};"),
            Net48,
            Hidden(DiagnosticIds.PQC014, Text).WithLocation(0));

    [Theory]
    [InlineData("var a = Aes.Create();")]
    [InlineData("var d = DES.Create();")]
    [InlineData("var a = SymmetricAlgorithm.Create(\"AES\");")]
    [InlineData("var a = SymmetricAlgorithm.Create(name);")]
    [InlineData("var weak = TripleDES.IsWeakKey(new byte[24]);")]
    public Task OtherCiphersOrNoInstance_ReportsNothing(string statement) =>
        VerifyAsync<TripleDesAnalyzer>(Source(statement));

    [Fact]
    public Task SymmetricAlgorithmNamedAtRunTime_IsPqc005() =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            Source("var a = {|#0:SymmetricAlgorithm.Create(name)|};"),
            Info(DiagnosticIds.PQC005).WithLocation(0));
}
