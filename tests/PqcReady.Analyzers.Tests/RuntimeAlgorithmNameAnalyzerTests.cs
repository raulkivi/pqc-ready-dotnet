using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;
using P = PqcReady.Core.DiagnosticProperties;

namespace PqcReady.Analyzers.Tests;

public class RuntimeAlgorithmNameAnalyzerTests
{
    private const string Usings = "using System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n";
    private const string Message = "Algorithm name is not a compile-time constant; the algorithm cannot be classified";

    private static Task Verify(string body, params DiagnosticResult[] expected) =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            Usings + "class C { static readonly string Field = \"RSA\"; void M(string name, RSA rsa, byte[] data, RSACryptoServiceProvider csp, DSACryptoServiceProvider dsaCsp, object boxed) { " + body + " } }",
            expected);

    private static DiagnosticResult Runtime() => Info(DiagnosticIds.PQC005).WithLocation(0).WithMessage(Message);

    [Theory]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(name)|};")]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(name, 1)|};")]
    [InlineData("var r = {|#0:AsymmetricAlgorithm.Create(name)|};")]
    [InlineData("var r = {|#0:HashAlgorithm.Create(name)|};")]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(Field)|};")]
    [InlineData("var r = {|#0:CryptoConfig.CreateFromName(\"R\" + name)|};")]
    [InlineData("var r = rsa.SignData(data, {|#0:new HashAlgorithmName(name)|}, RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = new CertificateRequest(\"CN=x\", rsa, {|#0:new HashAlgorithmName(name)|}, RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = {|#0:csp.SignData(data, name)|};")]
    [InlineData("var r = {|#0:csp.VerifyData(data, name, data)|};")]
    [InlineData("var r = {|#0:csp.SignHash(data, name)|};")]
    [InlineData("var r = {|#0:dsaCsp.VerifyHash(data, Field, data)|};")]
    [InlineData("var r = csp.SignHash(data, {|#0:CryptoConfig.MapNameToOID(name)|});")]
    [InlineData("var r = csp.SignData(data, {|#0:CryptoConfig.MapNameToOID(name)|});")]
    public Task NonConstantName_Reports(string body) => Verify(body, Runtime());

    [Theory]
    [InlineData("var r = CryptoConfig.CreateFromName(\"RSA\");")]
    [InlineData("var r = CryptoConfig.CreateFromName(\"NoSuchAlgorithm\");")]
    [InlineData("var r = CryptoConfig.CreateFromName(\"AES\");")]
    [InlineData("var r = AsymmetricAlgorithm.Create(\"RSA\");")]
    [InlineData("const string local = \"SHA1\"; var r = HashAlgorithm.Create(local);")]
    [InlineData("var r = rsa.SignData(data, new HashAlgorithmName(\"SHA256\"), RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = new HashAlgorithmName(name);")]
    [InlineData("var r = RSA.Create();")]
    [InlineData("var r = csp.SignData(data, \"SHA1\");")]
    [InlineData("var r = csp.SignHash(data, CryptoConfig.MapNameToOID(\"SHA1\"));")]
    [InlineData("var r = csp.SignData(data, SHA1.Create());")]
    [InlineData("var r = csp.SignData(data, typeof(SHA1));")]
    [InlineData("var r = csp.SignData(data, boxed);")]
    [InlineData("var r = csp.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);")]
    [InlineData("var r = CryptoConfig.MapNameToOID(name);")]
    public Task ConstantNameOrOtherCall_ReportsNothing(string body) => Verify(body);

    private static Task VerifyBouncyCastle(string body, params DiagnosticResult[] expected) =>
        VerifyAsync<RuntimeAlgorithmNameAnalyzer>(
            "using Org.BouncyCastle.Asn1;\nusing Org.BouncyCastle.Security;\nclass C { void M(string name, byte[] data, DerObjectIdentifier oid) { " + body + " } }",
            BouncyCastle,
            expected);

    [Theory]
    [InlineData("var r = {|#0:SignerUtilities.GetSigner(name)|};")]
    [InlineData("var r = {|#0:SignerUtilities.GetSigner(\"SHA256with\" + name)|};")]
    [InlineData("var r = {|#0:SignerUtilities.InitSigner(name, true, null, null)|};")]
    [InlineData("var r = {|#0:DigestUtilities.GetDigest(name)|};")]
    [InlineData("var r = {|#0:DigestUtilities.CalculateDigest(name, data)|};")]
    [InlineData("var r = {|#0:CipherUtilities.GetCipher(name)|};")]
    [InlineData("var r = {|#0:GeneratorUtilities.GetKeyGenerator(name)|};")]
    [InlineData("var r = {|#0:WrapperUtilities.GetWrapper(name)|};")]
    [InlineData("var r = {|#0:GeneratorUtilities.GetKeyPairGenerator(name)|};")]
    [InlineData("var r = {|#0:AgreementUtilities.GetBasicAgreement(name)|};")]
    public Task BouncyCastleNonConstantName_Reports(string body) => VerifyBouncyCastle(body, Runtime());

    // An OID object is not a name; the DerObjectIdentifier overloads are not name factories.
    [Theory]
    [InlineData("var r = SignerUtilities.GetSigner(\"SHA256withRSA\");")]
    [InlineData("var r = SignerUtilities.GetSigner(\"NoSuchAlgorithm\");")]
    [InlineData("var r = DigestUtilities.GetDigest(\"SHA-256\");")]
    [InlineData("var r = SignerUtilities.GetSigner(oid);")]
    [InlineData("var r = DigestUtilities.GetDigest(oid);")]
    [InlineData("var r = GeneratorUtilities.GetKeyPairGenerator(oid);")]
    public Task BouncyCastleConstantNameOrOidObject_ReportsNothing(string body) => VerifyBouncyCastle(body);

    [Fact]
    public async Task Diagnostic_carries_the_unknown_classification_and_no_algorithm()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync<RuntimeAlgorithmNameAnalyzer>(
            Usings + "class C { void M(string n) { CryptoConfig.CreateFromName(n); } }", Net80);
        var properties = diagnostics.Single(d => d.Id == RuleIds.PQC005).Properties;

        Assert.Equal(nameof(Classification.Unknown), properties[P.Classification]);
        Assert.False(properties.ContainsKey(P.Algorithm));
    }
}
