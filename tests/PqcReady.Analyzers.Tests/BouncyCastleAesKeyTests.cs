using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>PQC013 for Bouncy Castle, where the cipher and its key are separate objects that <c>Init</c> brings together.</summary>
public class BouncyCastleAesKeyTests
{
    private static string Source(string statement) =>
        $$"""
        using Org.BouncyCastle.Crypto;
        using Org.BouncyCastle.Crypto.Engines;
        using Org.BouncyCastle.Crypto.Modes;
        using Org.BouncyCastle.Crypto.Paddings;
        using Org.BouncyCastle.Crypto.Parameters;
        using Org.BouncyCastle.Security;
        class C { void M(byte[] unknown, byte[] iv, int bits, SecureRandom random, IBlockCipher other) { {{statement}} } }
        """;

    private static DiagnosticResult Below(int bits, string source = "") =>
        Hidden(DiagnosticIds.PQC013, $"'AES' with {bits}-bit key{source} is below the CNSA 1.0 interim (minimum 256 bits)").WithLocation(0);

    // Both package lines: .NET Framework applications often still reference 1.x.
    private static async Task Verify(string statement, params DiagnosticResult[] expected)
    {
        await VerifyAsync<AesKeySizeAnalyzer>(Source(statement), BouncyCastle, expected);
        await VerifyAsync<AesKeySizeAnalyzer>(Source(statement), BouncyCastle1, expected);
    }

    [Theory]
    [InlineData("var e = new AesEngine(); e.Init(true, {|#0:new KeyParameter(new byte[16])|});")]
    [InlineData("new AesLightEngine().Init(true, {|#0:new KeyParameter(new byte[16])|});")]
    [InlineData("new RijndaelEngine().Init(true, {|#0:new KeyParameter(new byte[16])|});")]
    [InlineData("IBlockCipher e = new AesEngine(); e.Init(true, {|#0:new KeyParameter(new byte[16])|});")]
    [InlineData("var key = new byte[16]; random.NextBytes(key); var p = new KeyParameter(key); new AesEngine().Init(true, {|#0:p|});")]
    [InlineData("var c = new GcmBlockCipher(new AesEngine()); c.Init(true, {|#0:new AeadParameters(new KeyParameter(new byte[16]), 128, iv)|});")]
    [InlineData("var c = new PaddedBufferedBlockCipher(new CbcBlockCipher(new AesEngine()), new Pkcs7Padding()); c.Init(true, {|#0:new ParametersWithIV(new KeyParameter(new byte[16]), iv)|});")]
    [InlineData("var e = new AesEngine(); var m = new CbcBlockCipher(e); m.Init(true, {|#0:new ParametersWithIV(new KeyParameter(new byte[16]), iv)|});")]
    [InlineData("var c = CipherUtilities.GetCipher(\"AES/CBC/PKCS7Padding\"); c.Init(true, {|#0:new ParametersWithIV(new KeyParameter(new byte[16]), iv)|});")]
    [InlineData("var w = WrapperUtilities.GetWrapper(\"AESWRAP\"); w.Init(true, {|#0:new KeyParameter(new byte[16])|});")]
    [InlineData("new AesWrapEngine().Init(true, {|#0:new KeyParameter(new byte[16])|});")]
    [InlineData("new AesEngine().Init(true, {|#0:new KeyParameter(unknown, 0, 16)|});")]
    [InlineData("new AesEngine().Init(true, {|#0:new KeyParameter(SecureRandom.GetNextBytes(random, 16))|});")]
    [InlineData("var p = ParameterUtilities.CreateKeyParameter(\"AES\", {|#0:new byte[16]|});")]
    [InlineData("var g = {|#0:GeneratorUtilities.GetKeyGenerator(\"AES128\")|};")]
    [InlineData("var g = {|#0:GeneratorUtilities.GetKeyGenerator(\"2.16.840.1.101.3.4.1.2\")|};")]
    [InlineData("var g = GeneratorUtilities.GetKeyGenerator(\"AES\"); g.Init({|#0:new KeyGenerationParameters(random, 128)|}); g.GenerateKey();")]
    [InlineData("var c = {|#0:CipherUtilities.GetCipher(\"2.16.840.1.101.3.4.1.2\")|};")]
    [InlineData("var w = {|#0:WrapperUtilities.GetWrapper(\"2.16.840.1.101.3.4.1.5\")|};")]
    public Task Aes128_Reports(string statement) => Verify(statement, Below(128));

    [Theory]
    [InlineData("var g = {|#0:GeneratorUtilities.GetKeyGenerator(\"AES192\")|};")]
    [InlineData("new AesEngine().Init(true, {|#0:new KeyParameter(new byte[24])|});")]
    public Task Aes192_Reports(string statement) => Verify(statement, Below(192));

    // Bouncy Castle generates 192-bit keys when "AES" is not sized by Init.
    [Theory]
    [InlineData("var g = GeneratorUtilities.GetKeyGenerator(\"AES\"); var k = {|#0:g.GenerateKey()|};")]
    [InlineData("var k = {|#0:GeneratorUtilities.GetKeyGenerator(\"AES\").GenerateKey()|};")]
    public Task UnsizedKeyGenerator_ReportsTheDefault(string statement) => Verify(statement, Below(192, " (type default)"));

    [Theory]
    [InlineData("new AesEngine().Init(true, new KeyParameter(new byte[32]));")]
    [InlineData("new AesEngine().Init(true, new KeyParameter(unknown));")]
    [InlineData("new AesEngine().Init(true, new KeyParameter(new byte[64], 0, 32));")]
    [InlineData("new AesEngine().Init(true, new KeyParameter(new byte[16], 0, bits));")]
    [InlineData("new TwofishEngine().Init(true, new KeyParameter(new byte[16]));")]
    [InlineData("other.Init(true, new KeyParameter(new byte[16]));")]
    [InlineData("var c = new CbcBlockCipher(new CamelliaEngine()); c.Init(true, new ParametersWithIV(new KeyParameter(new byte[16]), iv));")]
    [InlineData("var c = CipherUtilities.GetCipher(\"Twofish/CBC/PKCS7Padding\"); c.Init(true, new KeyParameter(new byte[16]));")]
    [InlineData("IBlockCipher e = new AesEngine(); e = other; e.Init(true, new KeyParameter(new byte[16]));")]
    [InlineData("var c = new CbcBlockCipher(new AesEngine()); c.Init(true, new ParametersWithIV(new KeyParameter(new byte[32]), new byte[16]));")]
    [InlineData("var p = new KeyParameter(new byte[16]);")]
    [InlineData("var p = ParameterUtilities.CreateKeyParameter(\"AES\", new byte[32]);")]
    [InlineData("var p = ParameterUtilities.CreateKeyParameter(\"Twofish\", new byte[16]);")]
    [InlineData("var g = GeneratorUtilities.GetKeyGenerator(\"AES256\"); g.GenerateKey();")]
    [InlineData("var g = GeneratorUtilities.GetKeyGenerator(\"AES\");")]
    [InlineData("var g = GeneratorUtilities.GetKeyGenerator(\"AES\"); g.Init(new KeyGenerationParameters(random, 256)); g.GenerateKey();")]
    [InlineData("var g = GeneratorUtilities.GetKeyGenerator(\"AES\"); g.Init(new KeyGenerationParameters(random, bits)); g.GenerateKey();")]
    public Task Aes256OtherCipherOrUnknown_ReportsNothing(string statement) => Verify(statement);

    // The key is reported where the name and the bytes meet, not again at Init.
    [Fact]
    public Task NamedKeyParameterPassedToInit_ReportsOnce() =>
        Verify("var p = ParameterUtilities.CreateKeyParameter(\"AES\", {|#0:new byte[16]|}); new AesEngine().Init(true, p);", Below(128));

    [Fact]
    public Task AesFastEngineOfBouncyCastle1_Reports() =>
        VerifyAsync<AesKeySizeAnalyzer>(
            Source("new AesFastEngine().Init(true, {|#0:new KeyParameter(new byte[16])|});"),
            BouncyCastle1,
            Below(128));

    // Binds with a compiler error; following the constructor arguments must stop instead of overflowing the stack.
    [Fact]
    public Task CircularConstruction_ReportsNothing() =>
        VerifyAsync<AesKeySizeAnalyzer>(
            Source("CbcBlockCipher a = new CbcBlockCipher({|CS0841:b|}), b = new CbcBlockCipher(a); a.Init(true, new KeyParameter(new byte[16]));"),
            BouncyCastle);
}
