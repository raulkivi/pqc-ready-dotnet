using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class EccCurveAnalyzerTests
{
    private static string Message(string algorithm, string curve) =>
        $"'{algorithm}' with curve {curve} is outside P-384 and P-521 (NSA PP-26-4956 action 1 inventory list; CNSA 1.0 names P-384)";

    private static Task Verify(string members, string statement, string algorithm, string curve) =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            class C { {{members}} void M() { {{statement}} } }
            """,
            Warning(DiagnosticIds.PQC012, Message(algorithm, curve)).WithLocation(0));

    public static TheoryData<string, string, string> BclCurves() => new()
    {
        { "var r = ECDsa.Create({|#0:ECCurve.NamedCurves.nistP256|});", "ECDSA", "P-256" },
        { "var r = ECDiffieHellman.Create({|#0:ECCurve.NamedCurves.nistP256|});", "ECDH", "P-256" },
        { "var r = new ECDsaCng({|#0:ECCurve.NamedCurves.nistP256|});", "ECDSA", "P-256" },
        { "var r = new ECDiffieHellmanCng({|#0:ECCurve.NamedCurves.nistP256|});", "ECDH", "P-256" },
        { "var r = new ECDsaCng(); r.GenerateKey({|#0:ECCurve.NamedCurves.brainpoolP256r1|});", "ECDSA", "brainpoolP256r1" },
        { "var r = new ECDiffieHellmanCng(); r.GenerateKey({|#0:ECCurve.NamedCurves.brainpoolP384r1|});", "ECDH", "brainpoolP384r1" },
        { "ECDsa e = ECDsa.Create(); e.GenerateKey({|#0:ECCurve.NamedCurves.brainpoolP256r1|});", "ECDSA", "brainpoolP256r1" },
        { "ECDiffieHellman e = ECDiffieHellman.Create(); e.GenerateKey({|#0:ECCurve.NamedCurves.nistP256|});", "ECDH", "P-256" },
        { "var r = ECDsa.Create({|#0:ECCurve.CreateFromFriendlyName(\"nistP256\")|});", "ECDSA", "P-256" },
        { "var r = ECDsa.Create({|#0:ECCurve.CreateFromFriendlyName(\"secP256k1\")|});", "ECDSA", "secp256k1" },
        { "var r = ECDsa.Create({|#0:ECCurve.CreateFromFriendlyName(Name)|});", "ECDSA", "P-256" },
        { "var r = ECDsa.Create({|#0:ECCurve.CreateFromValue(\"1.2.840.10045.3.1.7\")|});", "ECDSA", "P-256" },
        { "var r = ECDsa.Create({|#0:ECCurve.CreateFromValue(\"1.3.132.0.10\")|});", "ECDSA", "secp256k1" },
        { "var r = ECDsa.Create({|#0:ECCurve.CreateFromValue(\"1.3.36.3.3.2.8.1.1.7\")|});", "ECDSA", "brainpoolP256r1" },
        { "var r = ECDsa.Create({|#0:new ECParameters { Curve = ECCurve.NamedCurves.nistP256 }|});", "ECDSA", "P-256" },
        { "var r = ECDiffieHellman.Create({|#0:new ECParameters { Curve = ECCurve.NamedCurves.nistP256 }|});", "ECDH", "P-256" },
        { "var p = new ECParameters { Curve = ECCurve.NamedCurves.nistP256 }; var r = ECDiffieHellman.Create({|#0:p|});", "ECDH", "P-256" },
        { "ECParameters p = default; p.Curve = ECCurve.NamedCurves.brainpoolP256r1; var r = ECDiffieHellman.Create({|#0:p|});", "ECDH", "brainpoolP256r1" },
        { "var e = ECDiffieHellman.Create(); e.ImportParameters({|#0:new ECParameters { Curve = ECCurve.NamedCurves.nistP256 }|});", "ECDH", "P-256" },
        { "var e = ECDsa.Create(); e.ImportParameters({|#0:new ECParameters { Curve = ECCurve.NamedCurves.nistP256 }|});", "ECDSA", "P-256" },
        { "var r = new ECDsaCng({|#0:256|});", "ECDSA", "P-256" },
        { "var r = new ECDsaOpenSsl({|#0:256|});", "ECDSA", "P-256" },
        { "var r = new ECDiffieHellmanCng({|#0:256|});", "ECDH", "P-256" },
        { "var r = new ECDiffieHellmanOpenSsl(keySize: {|#0:256|});", "ECDH", "P-256" },
        { "const int Bits = 256; var r = new ECDsaCng({|#0:Bits|});", "ECDSA", "P-256" },
        { "var e = ECDsa.Create(); {|#0:e.KeySize = 256|};", "ECDSA", "P-256" },
        { "var e = ECDiffieHellman.Create(); {|#0:e.KeySize = 256|};", "ECDH", "P-256" },
        { "var e = new ECDsaOpenSsl { {|#0:KeySize = 256|} };", "ECDSA", "P-256" },
        { "var curve = ECCurve.NamedCurves.nistP256; using var key = ECDsa.Create({|#0:curve|});", "ECDSA", "P-256" },
        { "var curve = ECCurve.CreateFromFriendlyName(\"secP256k1\"); var other = curve; using var key = ECDiffieHellman.Create({|#0:other|});", "ECDH", "secp256k1" },
        { "var curve = ECCurve.NamedCurves.brainpoolP256r1; var r = new ECDsaCng(); r.GenerateKey({|#0:curve|});", "ECDSA", "brainpoolP256r1" },
        { "var curve = ECCurve.NamedCurves.nistP256; var p = new ECParameters { Curve = curve }; var r = ECDsa.Create({|#0:p|});", "ECDSA", "P-256" },
    };

    [Theory, MemberData(nameof(BclCurves))]
    public Task CurveOtherThanP384OrP521_Reports(string statement, string algorithm, string curve) =>
        Verify("const string Name = \"nistP256\";", statement, algorithm, curve);

    public static TheoryData<string, string> BouncyCastleCurves() => new()
    {
        { "ECNamedCurveTable.GetByName({|#0:\"secp256r1\"|})", "P-256" },
        { "ECNamedCurveTable.GetByName({|#0:\"P-256\"|})", "P-256" },
        { "ECNamedCurveTable.GetByName({|#0:\"secp256k1\"|})", "secp256k1" },
        { "ECNamedCurveTable.GetByName({|#0:\"brainpoolP256r1\"|})", "brainpoolP256r1" },
        { "SecNamedCurves.GetByName({|#0:\"secp256r1\"|})", "P-256" },
        { "CustomNamedCurves.GetByName({|#0:\"secp256k1\"|})", "secp256k1" },
        { "ECNamedCurveTable.GetByName({|#0:Name|})", "P-256" },
    };

    [Theory, MemberData(nameof(BouncyCastleCurves))]
    public Task BouncyCastleCurveLookup_Reports(string call, string curve) =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using Org.BouncyCastle.Asn1.Sec;
            using Org.BouncyCastle.Asn1.X9;
            using Org.BouncyCastle.Crypto.EC;
            class C { const string Name = "secp256r1"; void M() { var r = {{call}}; } }
            """,
            BouncyCastle,
            Warning(DiagnosticIds.PQC012, Message("ECDSA", curve)).WithLocation(0));

    [Theory]
    [InlineData("var r = ECDsa.Create(ECCurve.NamedCurves.nistP384);")]
    [InlineData("var r = ECDsa.Create(ECCurve.NamedCurves.nistP521);")]
    [InlineData("var r = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);")]
    [InlineData("var r = ECDsa.Create(ECCurve.CreateFromFriendlyName(\"nistP384\"));")]
    [InlineData("var r = ECDsa.Create(ECCurve.CreateFromValue(\"1.3.132.0.34\"));")]
    [InlineData("var r = ECDsa.Create();")]
    [InlineData("var r = ECDsa.Create(Curve);")]
    [InlineData("var r = ECDsa.Create(ECCurve.CreateFromFriendlyName(Runtime));")]
    [InlineData("var r = ECDsa.Create(ECCurve.CreateFromFriendlyName(\"unknownCurve\"));")]
    [InlineData("var c = ECCurve.NamedCurves.nistP256;")]
    [InlineData("var p = new ECParameters { Curve = ECCurve.NamedCurves.nistP384 };")]
    [InlineData("var p = new ECParameters { Curve = ECCurve.NamedCurves.nistP256 };")]
    [InlineData("ECParameters p = default; p.Curve = ECCurve.NamedCurves.nistP256;")]
    [InlineData("var r = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP384 });")]
    [InlineData("ECParameters p = default; p.Curve = ECCurve.NamedCurves.nistP256; p.Curve = Curve; var r = ECDsa.Create(p);")]
    [InlineData("Other.Use(ECCurve.NamedCurves.nistP256);")]
    [InlineData("var r = new ECDsaCng(384);")]
    [InlineData("var r = new ECDsaOpenSsl(521);")]
    [InlineData("var r = new ECDiffieHellmanCng(384);")]
    [InlineData("var r = new ECDiffieHellmanOpenSsl(521);")]
    [InlineData("var r = new ECDsaCng(RuntimeBits);")]
    [InlineData("var r = new ECDsaCng(1000);")]
    [InlineData("var r = new ECDsaCng(192);")]
    [InlineData("var r = new ECDsaCng(224);")]
    [InlineData("var r = new ECDsaCng(0);")]
    [InlineData("var r = new ECDsaCng(-1);")]
    [InlineData("var r = new ECDsaCng(int.MaxValue);")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 192;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 224;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 0;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = -1;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 1000;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = int.MaxValue;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 521;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 256; e.GenerateKey(ECCurve.NamedCurves.nistP384);")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 256; e.ImportParameters(P384);")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 256; e.KeySize = 384;")]
    [InlineData("var e = ECDsa.Create(); if (RuntimeBits > 0) { e.KeySize = 256; } e.GenerateKey(ECCurve.NamedCurves.nistP384);")]
    [InlineData("using var e = ECDsa.Create(); e.KeySize = 256; e.GenerateKey(ECCurve.NamedCurves.nistP384);")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 384;")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = RuntimeBits;")]
    [InlineData("var r = RSA.Create(); r.KeySize = 256;")]
    [InlineData("var curve = ECCurve.NamedCurves.nistP384; var r = ECDsa.Create(curve);")]
    [InlineData("var curve = ECCurve.NamedCurves.nistP256; curve = ECCurve.NamedCurves.nistP384; var r = ECDsa.Create(curve);")]
    [InlineData("var curve = ECCurve.NamedCurves.nistP256; curve = Curve; var r = ECDsa.Create(curve);")]
    [InlineData("var curve = ECCurve.NamedCurves.nistP256; Replace(ref curve); var r = ECDsa.Create(curve);")]
    [InlineData("ECCurve curve = {|CS0165:curve|}; var r = ECDsa.Create(curve);")]
    [InlineData("ECCurve a = {|CS0841:b|}; ECCurve b = a; var r = ECDsa.Create(a);")]
    public Task AllowedUnknownOrUnrelated_ReportsNothing(string statement) =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            static class Other { public static void Use(ECCurve curve) { } }
            class C { static ECCurve Curve; static string Runtime = "nistP256"; static int RuntimeBits = 256; static ECParameters P384 = new ECParameters { Curve = ECCurve.NamedCurves.nistP384 }; static void Replace(ref ECCurve c) => c = Curve; void M() { {{statement}} } }
            """);

    [Theory]
    [InlineData("ECNamedCurveTable.GetByName(\"secp384r1\")")]
    [InlineData("ECNamedCurveTable.GetByName(\"secp521r1\")")]
    [InlineData("ECNamedCurveTable.GetByName(\"P-384\")")]
    [InlineData("ECNamedCurveTable.GetByName(\"unknown\")")]
    [InlineData("ECNamedCurveTable.GetByName(Runtime)")]
    public Task BouncyCastleAllowedOrUnknown_ReportsNothing(string call) =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using Org.BouncyCastle.Asn1.X9;
            class C { static string Runtime = "secp256r1"; void M() { var r = {{call}}; } }
            """,
            BouncyCastle);

    [Theory]
    [InlineData("var e = ECDsa.Create(); {|#0:e.KeySize = 256|};")]
    [InlineData("var e = ECDsa.Create(); e.KeySize = 384; {|#0:e.KeySize = 256|};")]
    [InlineData("var e = ECDsa.Create(); {|#0:e.KeySize = 256|}; e.Dispose();")]
    [InlineData("var e = ECDsa.Create(); {|#0:e.KeySize = 256|}; if (RuntimeBits > 0) { e.KeySize = 384; }")]
    public Task LastKeySizeAssignment_StillReports(string statement) =>
        Verify("static int RuntimeBits = 256;", statement, "ECDSA", "P-256");

    [Fact]
    public Task KeySizeOverriddenByGenerateKey_ReportsOnlyTheCurve() =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            class C { void M() { var e = ECDsa.Create(); e.KeySize = 256; e.GenerateKey({|#0:ECCurve.NamedCurves.nistP256|}); } }
            """,
            Warning(DiagnosticIds.PQC012, Message("ECDSA", "P-256")).WithLocation(0));

    [Fact]
    public Task KeySizeOnField_StillReports() =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            class C { ECDsa key = ECDsa.Create(); void M() { {|#0:this.key.KeySize = 256|}; key.GenerateKey(ECCurve.NamedCurves.nistP384); } }
            """,
            Warning(DiagnosticIds.PQC012, Message("ECDSA", "P-256")).WithLocation(0));

    [Fact]
    public Task KeySizeInBranchBeforeGenerateKey_ReportsInOtherMethodOnly() =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            class C { void M(ECDsa e, bool b) { if (b) { e.GenerateKey(ECCurve.NamedCurves.nistP384); } {|#0:e.KeySize = 256|}; } }
            """,
            Warning(DiagnosticIds.PQC012, Message("ECDSA", "P-256")).WithLocation(0));
}
