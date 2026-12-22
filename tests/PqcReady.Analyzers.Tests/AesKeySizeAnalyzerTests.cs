using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class AesKeySizeAnalyzerTests
{
    private const string Below256 = "'AES' with 128-bit key is below the CNSA 1.0 interim (minimum 256 bits)";

    private static Task Verify(string members, string statement, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<AesKeySizeAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB0022
            using System.Security.Cryptography;
            class C { {{members}} void M() { {{statement}} } }
            """,
            expected);

    public static TheoryData<string> ReportedStatements() => new()
    {
        "var a = Aes.Create(); {|#0:a.KeySize = 128|};",
        "var a = new AesManaged { {|#0:KeySize = 128|} };",
        "var a = new AesCryptoServiceProvider(); {|#0:a.KeySize = 128|};",
        "var a = new AesCng(); {|#0:a.KeySize = 128|};",
        "const int Bits = 128; var a = Aes.Create(); {|#0:a.KeySize = Bits|};",
        "var a = Aes.Create(); {|#0:a.KeySize = 64 * 2|};",
        "var g = new AesGcm({|#0:new byte[16]|}, 16);",
        "var g = new AesCcm({|#0:new byte[16]|});",
        "var g = new AesGcm({|#0:new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }|}, 16);",
        "var g = new AesGcm({|#0:RandomNumberGenerator.GetBytes(16)|}, 16);",
        "var key = new byte[16]; var g = new AesGcm({|#0:key|}, 16);",
        "var g = new AesGcm({|#0:new byte[Bytes]|}, 16);",
        "var g = new AesGcm(tagSizeInBytes: 16, key: {|#0:new byte[16]|});",
        "var g = new AesCcm(key: {|#0:new byte[16]|});",
        "var a = Aes.Create(); {|#0:a.Key = new byte[16]|};",
        "var a = new AesManaged { {|#0:Key = new byte[16]|} };",
        "var a = Aes.Create(); {|#0:a.Key = RandomNumberGenerator.GetBytes(16)|};",
        "var key = new byte[Bytes]; var a = Aes.Create(); {|#0:a.Key = key|};",
        "var g = new AesGcm({|#0:stackalloc byte[16]|}, 16);",
        "var g = new AesCcm({|#0:stackalloc byte[Bytes]|});",
        "System.Span<byte> key = stackalloc byte[16]; var g = new AesGcm({|#0:key|}, 16);",
        "System.Span<byte> key = stackalloc byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }; var g = new AesGcm({|#0:key|}, 16);",
        "var a = Aes.Create(); a.CreateEncryptor({|#0:new byte[16]|}, new byte[16]);",
        "var a = Aes.Create(); a.CreateDecryptor({|#0:new byte[16]|}, new byte[16]);",
        "var a = Aes.Create(); a.CreateEncryptor(rgbIV: new byte[16], rgbKey: {|#0:new byte[16]|});",
        "var key = new byte[16]; var a = Aes.Create(); a.CreateEncryptor({|#0:key|}, new byte[16]);",
        "var a = new AesManaged(); a.CreateEncryptor({|#0:new byte[16]|}, new byte[16]);",
        "var a = new AesCryptoServiceProvider(); a.CreateDecryptor({|#0:new byte[16]|}, new byte[16]);",
        "var a = new RijndaelManaged(); {|#0:a.KeySize = 128|};",
        "var a = new RijndaelManaged { {|#0:KeySize = 128|} };",
        "var a = Rijndael.Create(); {|#0:a.KeySize = 128|};",
        "var a = new RijndaelManaged(); {|#0:a.Key = new byte[16]|};",
        "var a = new RijndaelManaged(); a.CreateEncryptor({|#0:new byte[16]|}, new byte[16]);",
        "var a = new RijndaelManaged(); a.CreateDecryptor({|#0:new byte[16]|}, new byte[16]);",
    };

    [Theory, MemberData(nameof(ReportedStatements))]
    public Task AesBelow256_Reports(string statement) =>
        Verify("const int Bytes = 16;", statement, Hidden(DiagnosticIds.PQC013, Below256).WithLocation(0));

    [Fact]
    public Task Aes192_ReportsWithItsSize() =>
        Verify(
            string.Empty,
            "var g = new AesGcm({|#0:new byte[24]|}, 16);",
            Hidden(DiagnosticIds.PQC013, "'AES' with 192-bit key is below the CNSA 1.0 interim (minimum 256 bits)").WithLocation(0));

    [Theory]
    [InlineData("var a = Aes.Create(); a.KeySize = 256;")]
    [InlineData("var a = Aes.Create();")]
    [InlineData("var a = Aes.Create(); a.KeySize = Runtime;")]
    [InlineData("var g = new AesGcm(new byte[32], 16);")]
    [InlineData("var g = new AesCcm(new byte[32]);")]
    [InlineData("var g = new AesGcm(new byte[Runtime], 16);")]
    [InlineData("var g = new AesGcm(RandomNumberGenerator.GetBytes(32), 16);")]
    [InlineData("var g = new AesGcm(Key, 16);")]
    [InlineData("var key = new byte[16]; key = new byte[32]; var g = new AesGcm(key, 16);")]
    [InlineData("var g = new AesGcm(new byte[10], 16);")]
    [InlineData("var a = Aes.Create(); a.Key = new byte[32];")]
    [InlineData("var a = Aes.Create(); a.Key = Key;")]
    [InlineData("var a = Aes.Create(); a.Key = new byte[10];")]
    [InlineData("var a = Aes.Create(); a.CreateEncryptor(new byte[32], new byte[16]);")]
    [InlineData("var a = Aes.Create(); a.CreateDecryptor(new byte[32], new byte[16]);")]
    [InlineData("var a = Aes.Create(); a.CreateEncryptor(new byte[Runtime], new byte[16]);")]
    [InlineData("var a = Aes.Create(); a.CreateEncryptor(Key, new byte[16]);")]
    [InlineData("var a = Aes.Create(); a.CreateEncryptor();")]
    [InlineData("var d = DES.Create(); d.CreateEncryptor(new byte[8], new byte[8]);")]
    [InlineData("var a = new RijndaelManaged();")]
    [InlineData("var a = new RijndaelManaged(); a.KeySize = 256;")]
    [InlineData("var a = new RijndaelManaged(); a.KeySize = Runtime;")]
    [InlineData("var a = new RijndaelManaged(); a.Key = new byte[32];")]
    [InlineData("var a = new RijndaelManaged(); a.CreateEncryptor(new byte[32], new byte[16]);")]
    [InlineData("var d = TripleDES.Create(); d.CreateEncryptor(new byte[16], new byte[8]);")]
    [InlineData("var g = new AesGcm(stackalloc byte[32], 16);")]
    [InlineData("var g = new AesGcm(stackalloc byte[Runtime], 16);")]
    [InlineData("System.Span<byte> key = stackalloc byte[16]; key = stackalloc byte[32]; var g = new AesGcm(key, 16);")]
    public Task Aes256OrUnknown_ReportsNothing(string statement) =>
        Verify("static int Runtime = 16; static byte[] Key = new byte[16];", statement);

    // SymmetricAlgorithm.SetKey(ReadOnlySpan<byte>) exists only in the .NET 10 reference pack.
    [Theory]
    [InlineData("a.SetKey({|#0:new byte[16]|});", true)]
    [InlineData("a.SetKey({|#0:stackalloc byte[16]|});", true)]
    [InlineData("a.SetKey(new byte[32]);", false)]
    [InlineData("a.SetKey(new byte[Runtime]);", false)]
    [InlineData("a.SetKey(Key);", false)]
    public Task SetKey_ReportsBelow256Only(string call, bool reported) =>
        VerifyAsync<AesKeySizeAnalyzer>(
            $$"""
            using System.Security.Cryptography;
            class C { static int Runtime = 16; static byte[] Key = new byte[16]; void M() { var a = Aes.Create(); {{call}} } }
            """,
            Net100,
            reported ? [Hidden(DiagnosticIds.PQC013, Below256).WithLocation(0)] : []);

    [Fact]
    public Task RijndaelSetKeyBelow256_Reports() =>
        VerifyAsync<AesKeySizeAnalyzer>(
            """
            #pragma warning disable SYSLIB0022
            using System.Security.Cryptography;
            class C { void M() { var a = new RijndaelManaged(); a.SetKey({|#0:new byte[16]|}); } }
            """,
            Net100,
            Hidden(DiagnosticIds.PQC013, Below256).WithLocation(0));

    // Binds with a compiler error; following the initializer must stop instead of overflowing the stack.
    [Theory]
    [InlineData("byte[] key = {|CS0165:key|}; var g = new AesGcm(key, 16);")]
    [InlineData("byte[] a = {|CS0841:b|}; byte[] b = a; var g = new AesGcm(a, 16);")]
    public Task SelfReferentialLocal_ReportsNothing(string statement) => Verify(string.Empty, statement);

    [Fact]
    public Task UnrelatedKeySizeProperty_ReportsNothing() =>
        VerifyAsync<AesKeySizeAnalyzer>(
            """
            class Box { public int KeySize { get; set; } }
            class C { void M() { var b = new Box(); b.KeySize = 128; } }
            """);

    [Fact]
    public Task RsaKeySize_ReportsNothing() =>
        Verify(string.Empty, "var r = System.Security.Cryptography.RSA.Create(); r.KeySize = 128;");
}
