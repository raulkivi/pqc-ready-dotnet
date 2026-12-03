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
    [InlineData("var r = RSA.Create();")]
    public Task NotBelowOrNotConstant_ReportsNothing(string statement) =>
        Verify("static int Runtime = 2048;", statement);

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
