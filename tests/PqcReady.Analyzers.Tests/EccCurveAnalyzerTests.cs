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
    public Task AllowedUnknownOrUnrelated_ReportsNothing(string statement) =>
        VerifyAsync<EccCurveAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            static class Other { public static void Use(ECCurve curve) { } }
            class C { static ECCurve Curve; static string Runtime = "nistP256"; void M() { {{statement}} } }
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
}
