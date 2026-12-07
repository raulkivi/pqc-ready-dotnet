using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class RsaKeySizeAnalyzerTests
{
    private const string Below3072 = "'RSA' with 2048-bit key is below the CNSA 1.0 interim (minimum 3072 bits)";

    private static Task Verify(string members, string statement, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            class C { {{members}} void M() { {{statement}} } }
            """,
            expected);

    public static TheoryData<string> ReportedStatements() => new()
    {
        "var r = RSA.Create({|#0:2048|});",
        "var r = new RSACryptoServiceProvider({|#0:2048|});",
        "var r = new RSACng({|#0:2048|});",
        "var r = new RSAOpenSsl({|#0:2048|});",
        "var r = RSA.Create(); {|#0:r.KeySize = 2048|};",
        "var r = new RSACng { {|#0:KeySize = 2048|} };",
        "const int Size = 2048; var r = RSA.Create({|#0:Size|});",
        "var r = RSA.Create({|#0:1024 * 2|});",
        "var r = RSA.Create({|#0:Fixed|});",
    };

    [Theory, MemberData(nameof(ReportedStatements))]
    public Task RsaBelow3072_ReportsAtSizeOrAssignment(string statement) =>
        Verify("const int Fixed = 2048;", statement, Info(DiagnosticIds.PQC010, Below3072).WithLocation(0));

    [Fact]
    public Task BouncyCastleKeyGenerationParameters_ReportsStrength() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            using Org.BouncyCastle.Crypto.Parameters;
            using Org.BouncyCastle.Math;
            using Org.BouncyCastle.Security;
            class C { void M() { var p = new RsaKeyGenerationParameters(BigInteger.One, new SecureRandom(), {|#0:1024|}, 80); } }
            """,
            BouncyCastle,
            Info(DiagnosticIds.PQC010, "'RSA' with 1024-bit key is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    [Theory]
    [InlineData("var r = RSA.Create(3072);")]
    [InlineData("var r = RSA.Create(4096);")]
    [InlineData("var r = new RSACng(3072);")]
    [InlineData("var r = RSA.Create(); r.KeySize = 3072;")]
    [InlineData("var r = RSA.Create(int.Parse(\"2048\"));")]
    [InlineData("var r = RSA.Create(Runtime);")]
    [InlineData("var r = RSA.Create(); r.KeySize = Runtime;")]
    [InlineData("var r = RSA.Create(); r.ImportFromPem(\"x\");")]
    [InlineData("var r = RSA.Create(); r.ImportParameters(default);")]
    [InlineData("var r = new RSACng { KeySize = 4096 };")]
    [InlineData("var r = RSA.Create(default(RSAParameters));")]
    [InlineData("Keep(RSA.Create());")]
    [InlineData("field = RSA.Create();")]
    public Task NotBelowOrNotConstant_ReportsNothing(string statement) =>
        Verify("static int Runtime = 2048; RSA field; static void Keep(RSA r) { }", statement);

    // Documented defaults: RSA.Create() and RSACng() and RSAOpenSsl() 2048, RSACryptoServiceProvider() 1024.
    [Theory]
    [InlineData("var r = {|#0:RSA.Create()|};", 2048)]
    [InlineData("using var r = {|#0:RSA.Create()|};", 2048)]
    [InlineData("var r = {|#0:new RSACng()|};", 2048)]
    [InlineData("var r = {|#0:new RSAOpenSsl()|};", 2048)]
    [InlineData("var r = {|#0:new RSACryptoServiceProvider()|};", 1024)]
    [InlineData("var r = {|#0:RSA.Create()|}; var s = r.SignData(new byte[1], HashAlgorithmName.SHA384, RSASignaturePadding.Pss);", 2048)]
    public Task TypeDefaultKeySize_ReportsAtCreation(string statement, int bits) =>
        Verify(
            string.Empty,
            statement,
            Info(DiagnosticIds.PQC010, $"'RSA' with {bits}-bit key (type default) is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    // Probe on .NET Framework 4.8.1: RSA.Create() returns RSACryptoServiceProvider with KeySize 1024.
    [Theory]
    [InlineData("var r = {|#0:RSA.Create()|};")]
    [InlineData("var r = {|#0:new RSACryptoServiceProvider()|};")]
    public Task NetFramework_TypeDefaultIs1024(string statement) =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            $"using System.Security.Cryptography;\nclass C {{ void M() {{ {statement} }} }}",
            Net48,
            Info(DiagnosticIds.PQC010, "'RSA' with 1024-bit key (type default) is below the CNSA 1.0 interim (minimum 3072 bits)").WithLocation(0));

    [Theory]
    [InlineData("var r = RSA.Create(4096);")]
    [InlineData("var r = RSA.Create(); r.KeySize = 4096;")]
    public Task NetFramework_ExplicitSize_KeepsItsOwnSize(string statement) =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            $"using System.Security.Cryptography;\nclass C {{ void M() {{ {statement} }} }}",
            Net48);

    [Fact]
    public Task DsaTypeDefault_ReportsNothing() => Verify(string.Empty, "var d = DSA.Create();");

    [Theory]
    [InlineData("var d = DSA.Create(1024);")]
    [InlineData("var d = new DSACryptoServiceProvider(1024);")]
    [InlineData("var d = DSA.Create(); d.KeySize = 1024;")]
    public Task Dsa_ReportsNothing_BecauseCatalogHasNoDsaKeySizeRule(string statement) =>
        Verify(string.Empty, statement);

    [Fact]
    public Task UnrelatedKeySizeProperty_ReportsNothing() =>
        VerifyAsync<RsaKeySizeAnalyzer>(
            """
            class Box { public int KeySize { get; set; } }
            class C { void M() { var b = new Box(); b.KeySize = 2048; var c = new Box { KeySize = 1024 }; } }
            """);
}
