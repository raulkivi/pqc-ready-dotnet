using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

public class ApprovedAlgorithmInventoryAnalyzerTests
{
    private const string Aes256 = "'AES' with 256-bit key is CNSA-approved (minimum 256 bits; inventory)";

    private static Task Verify(string statement, params Microsoft.CodeAnalysis.Testing.DiagnosticResult[] expected) =>
        VerifyAsync<ApprovedAlgorithmInventoryAnalyzer>(
            $$"""
            #pragma warning disable SYSLIB0022, SYSLIB0045
            using System.Security.Cryptography;
            using System.Security.Cryptography.Xml;
            class C { void M(byte[] bytes, RSA rsa) { {{statement}} } static Aes NewAes(int bits) { var a = Aes.Create(); a.KeySize = bits; return a; } }
            """,
            Net100,
            expected);

    private static Microsoft.CodeAnalysis.Testing.DiagnosticResult Approved(string message) =>
        Hidden("PQC022", message).WithLocation(0);

    private static string Sha2(int bits) => $"'SHA-2' with {bits}-bit output is CNSA-approved (minimum 384 bits; inventory)";

    [Theory]
    [InlineData("var a = Aes.Create(); {|#0:a.KeySize = 256|};")]
    [InlineData("var a = Aes.Create(); {|#0:a.Key = new byte[32]|};")]
    [InlineData("var g = new AesGcm({|#0:new byte[32]|}, 16);")]
    [InlineData("var a = new RijndaelManaged { {|#0:KeySize = 256|} };")]
    [InlineData("var a = NewAes({|#0:256|});")]
    public Task Aes256_IsListedOnce(string statement) => Verify(statement, Approved(Aes256));

    [Theory]
    [InlineData("var h = {|#0:SHA384.Create()|};", 384)]
    [InlineData("var h = {|#0:SHA512.HashData(bytes)|};", 512)]
    [InlineData("var h = {|#0:new HMACSHA384(bytes)|};", 384)]
    [InlineData("var h = {|#0:HashAlgorithm.Create(\"SHA512\")|};", 512)]
    [InlineData("var s = rsa.SignData(bytes, {|#0:HashAlgorithmName.SHA384|}, RSASignaturePadding.Pss);", 384)]
    [InlineData("System.Func<HashAlgorithm> f = {|#0:SHA384.Create|};", 384)]
    public Task ASha2HashFrom384Bits_IsListedOnce(string statement, int bits) => Verify(statement, Approved(Sha2(bits)));

    [Theory]
    [InlineData("var a = Aes.Create(); a.KeySize = 128;")]
    [InlineData("var a = Aes.Create();")]
    [InlineData("var a = Aes.Create(); a.Key = bytes;")]
    [InlineData("var h = SHA256.Create();")]
    [InlineData("var h = SHA1.Create();")]
    [InlineData("var h = SHA3_384.Create();")]
    [InlineData("var r = RSA.Create(3072);")]
    public Task AnythingElse_IsNotCalledApproved(string statement) => Verify(statement);

    [Fact]
    public Task AnXmlEncryptionUri_IsListed() =>
        VerifyAsync<ApprovedAlgorithmInventoryAnalyzer>(
            """
            using System.Security.Cryptography.Xml;
            class C { void M() { var m = new EncryptionMethod({|#0:EncryptedXml.XmlEncAES256Url|}); } }
            """,
            Net48Xml,
            Approved(Aes256));

    [Fact]
    public Task AJwtEncryptionName_IsListedByItsCipherAndHash() =>
        VerifyAsync<ApprovedAlgorithmInventoryAnalyzer>(
            """
            using Microsoft.IdentityModel.Tokens;
            class C { void M(SymmetricSecurityKey key) { var c = new EncryptingCredentials(key, {|#0:SecurityAlgorithms.Aes256KW|}, {|#1:SecurityAlgorithms.Aes256CbcHmacSha512|}); } }
            """,
            IdentityModelTokens,
            Approved(Aes256),
            Hidden("PQC022", Aes256).WithLocation(1),
            Hidden("PQC022", Sha2(512)).WithLocation(1));

    [Fact]
    public Task TheDataCipherAFrameworkCredentialDefaultsTo_IsListed() =>
        VerifyAsync<ApprovedAlgorithmInventoryAnalyzer>(
            """
            using System.IdentityModel.Tokens;
            using System.Security.Cryptography.X509Certificates;
            class C { void M(X509Certificate2 cert) { var c = {|#0:new EncryptedKeyEncryptingCredentials(cert)|}; } }
            """,
            Net48IdentityModel,
            Approved(Aes256));

    [Theory]
    [InlineData("var g = {|#0:GeneratorUtilities.GetKeyGenerator(\"AES256\")|};")]
    [InlineData("var c = {|#0:CipherUtilities.GetCipher(\"2.16.840.1.101.3.4.1.42\")|};")]
    [InlineData("var w = {|#0:WrapperUtilities.GetWrapper(\"2.16.840.1.101.3.4.1.45\")|};")]
    public Task ABouncyCastleNameThatStates256Bits_IsListed(string statement) =>
        VerifyAsync<ApprovedAlgorithmInventoryAnalyzer>($"using Org.BouncyCastle.Security; class C {{ void M() {{ {statement} }} }}", BouncyCastle, Approved(Aes256));

    [Fact]
    public Task ABouncyCastleKey_IsListed() =>
        VerifyAsync<ApprovedAlgorithmInventoryAnalyzer>(
            """
            using Org.BouncyCastle.Crypto.Engines;
            using Org.BouncyCastle.Crypto.Parameters;
            class C { void M() { var e = new AesEngine(); e.Init(true, {|#0:new KeyParameter(new byte[32])|}); } }
            """,
            BouncyCastle,
            Approved(Aes256));
}
