using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Catalog;
using PqcReady.Analyzers.Rules;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;

namespace PqcReady.Analyzers.Tests;

/// <summary>The two <c>SecurityAlgorithms</c> classes that SAML, WS-Security and JWT code take algorithm names from.</summary>
public class SecurityAlgorithmsTests
{
    private static string Token(string statement) =>
        $$"""
        using System.Collections.Generic;
        using Microsoft.IdentityModel.Tokens;
        class C { void M(SecurityKey key, SymmetricSecurityKey shared, string alg, List<string> list) { {{statement}} } }
        """;

    private static string Framework(string statement) =>
        $$"""
        using System.IdentityModel.Tokens;
        using System.Security.Cryptography.X509Certificates;
        class C { void M(SecurityKey key, SecurityKeyIdentifier id, X509Certificate2 cert) { {{statement}} } }
        """;

    private static DiagnosticResult At(string id, DiagnosticSeverity severity = DiagnosticSeverity.Hidden) => new DiagnosticResult(id, severity).WithLocation(0);

    // 5.x is the line .NET Framework applications often stay on.
    private static async Task VerifyToken<TAnalyzer>(string statement, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new()
    {
        await VerifyAsync<TAnalyzer>(Token(statement), IdentityModelTokens, expected);
        await VerifyAsync<TAnalyzer>(Token(statement), IdentityModelTokens5, expected);
    }

    [Theory]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.RsaSha256|});")]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.RsaSsaPssSha384|});")]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.EcdsaSha256|});")]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.RsaSha256Signature|});")]
    [InlineData("var c = new SigningCredentials(key, {|#0:\"RS256\"|});")]
    [InlineData("var c = new EncryptingCredentials(key, {|#0:SecurityAlgorithms.RsaOAEP|}, SecurityAlgorithms.Aes256CbcHmacSha512);")]
    [InlineData("var c = new EncryptingCredentials(key, {|#0:SecurityAlgorithms.RsaOaepKeyWrap|}, SecurityAlgorithms.Aes256CbcHmacSha512);")]
    [InlineData("var p = new TokenValidationParameters(); var a = new[] { {|#0:SecurityAlgorithms.RsaSha256|} };")]
    [InlineData("list.Add({|#0:SecurityAlgorithms.RsaSha256|});")]
    public Task ATokenPublicKeyAlgorithm_IsPqc001(string statement) =>
        VerifyToken<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(statement, At(DiagnosticIds.PQC001, DiagnosticSeverity.Warning));

    [Fact]
    public Task ACollectionExpression_IsPqc001() =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            Token("string[] a = [{|#0:SecurityAlgorithms.RsaSha256|}];"),
            IdentityModelTokens,
            At(DiagnosticIds.PQC001, DiagnosticSeverity.Warning));

    [Fact]
    public Task EcdhKeyAgreement_IsPqc001() =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
            Token("var c = new EncryptingCredentials(key, {|#0:SecurityAlgorithms.EcdhEsA256kw|}, SecurityAlgorithms.Aes256CbcHmacSha512);"),
            IdentityModelTokens,
            At(DiagnosticIds.PQC001, DiagnosticSeverity.Warning));

    [Theory]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.HmacSha256|});")]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.HmacSha256Signature|});")]
    [InlineData("var c = new SigningCredentials(key, SecurityAlgorithms.RsaSha384, {|#0:SecurityAlgorithms.Sha256Digest|});")]
    [InlineData("var c = new SigningCredentials(key, \"RS384\", {|#0:\"SHA256\"|});")]
    [InlineData("var c = new EncryptingCredentials(shared, {|#0:SecurityAlgorithms.Aes128CbcHmacSha256|});")]
    public Task ATokenHashBelow384Bits_IsPqc011(string statement) =>
        VerifyAsync<HashStrengthAnalyzer>(
            Token(statement),
            IdentityModelTokens,
            Hidden(DiagnosticIds.PQC011, "'SHA-2' with 256-bit output is below the CNSA 1.0 interim (minimum 384 bits)").WithLocation(0));

    [Theory]
    [InlineData("var c = new EncryptingCredentials(key, SecurityAlgorithms.Aes256KW, {|#0:SecurityAlgorithms.Aes128CbcHmacSha256|});", 128)]
    [InlineData("var c = new EncryptingCredentials(key, {|#0:SecurityAlgorithms.Aes128KW|}, SecurityAlgorithms.Aes256CbcHmacSha512);", 128)]
    [InlineData("var c = new EncryptingCredentials(key, SecurityAlgorithms.Aes256KW, {|#0:SecurityAlgorithms.Aes192CbcHmacSha384|});", 192)]
    public Task ATokenAesKeyBelow256Bits_IsPqc013(string statement, int bits) =>
        VerifyToken<AesKeySizeAnalyzer>(
            statement,
            Hidden(DiagnosticIds.PQC013, $"'AES' with {bits}-bit key is below the CNSA 1.0 interim (minimum 256 bits)").WithLocation(0));

    // RFC 7518 section 3.4 ties ES256 to P-256. The XML URI for ECDSA with SHA-256 names no curve.
    [Fact]
    public Task Es256_IsPqc012() =>
        VerifyToken<EccCurveAnalyzer>("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.EcdsaSha256|});", At(DiagnosticIds.PQC012, DiagnosticSeverity.Warning));

    [Theory]
    [InlineData("var c = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha384);")]
    [InlineData("var c = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha512);")]
    [InlineData("var c = new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256Signature);")]
    public Task AnApprovedOrUnstatedCurve_ReportsNothing(string statement) => VerifyToken<EccCurveAnalyzer>(statement);

    [Theory]
    [InlineData("var b = alg == SecurityAlgorithms.HmacSha256;")]
    [InlineData("var b = alg.Equals(SecurityAlgorithms.HmacSha256, System.StringComparison.OrdinalIgnoreCase);")]
    [InlineData("var b = list.Contains(SecurityAlgorithms.HmacSha256);")]
    [InlineData("var c = new SigningCredentials(key, SecurityAlgorithms.HmacSha384);")]
    [InlineData("var c = new SigningCredentials(key, alg);")]
    [InlineData("var s = \"HS256\";")]
    public Task AComparisonAStrongOrAnUnknownAlgorithm_ReportsNothing(string statement) => VerifyToken<HashStrengthAnalyzer>(statement);

    [Theory]
    [InlineData("var c = new EncryptingCredentials(key, id, {|#0:SecurityAlgorithms.TripleDesEncryption|});")]
    [InlineData("var c = new EncryptingCredentials(key, id, {|#0:\"http://www.w3.org/2001/04/xmlenc#des-cbc\"|});")]
    [InlineData("var c = new X509EncryptingCredentials(cert, {|#0:SecurityAlgorithms.TripleDesKeyWrap|});")]
    [InlineData("var c = new EncryptedKeyEncryptingCredentials(cert, \"http://www.w3.org/2001/04/xmlenc#rsa-1_5\", 192, {|#0:\"http://www.w3.org/2001/04/xmlenc#tripledes-cbc\"|});")]
    public Task AFrameworkLegacyCipher_IsPqc014(string statement) =>
        VerifyAsync<LegacyBlockCipherAnalyzer>(Framework(statement), Net48IdentityModel, At(DiagnosticIds.PQC014));

    [Theory]
    [InlineData("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.RsaSha1Signature|}, SecurityAlgorithms.Sha1Digest);")]
    [InlineData("var c = new EncryptedKeyEncryptingCredentials(cert, {|#0:\"http://www.w3.org/2001/04/xmlenc#rsa-1_5\"|}, 256, SecurityAlgorithms.Aes256Encryption);")]
    [InlineData("var c = new X509SigningCredentials(cert, {|#0:\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"|}, \"http://www.w3.org/2001/04/xmlenc#sha256\");")]
    public Task AFrameworkSignature_IsPqc001(string statement) =>
        VerifyAsync<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(Framework(statement), Net48IdentityModel, At(DiagnosticIds.PQC001, DiagnosticSeverity.Warning));

    [Fact]
    public Task AFrameworkSignatureAndItsDigest_AreBothPqc011() =>
        VerifyAsync<HashStrengthAnalyzer>(
            Framework("var c = new SigningCredentials(key, {|#0:SecurityAlgorithms.RsaSha1Signature|}, {|#1:SecurityAlgorithms.Sha1Digest|});"),
            Net48IdentityModel,
            At(DiagnosticIds.PQC011),
            new DiagnosticResult(DiagnosticIds.PQC011, DiagnosticSeverity.Hidden).WithLocation(1));

    // Every constant of both classes is in a table or named here as approved, unclassified or not an algorithm.
    [Fact]
    public async Task EveryConstant_IsKnown()
    {
        string[] expected = ["Aes256", "Sha384", "Sha512", "HmacSha384", "HmacSha512", "Sha384Digest", "Sha512Digest", "HmacSha384Signature", "HmacSha512Signature",
            "Aes256Encryption", "Aes256KeyWrap", "Aes256KW", "Aes256CbcHmacSha512", "Aes256Gcm", "Ripemd160Digest", "None", "ExclusiveC14n", "ExclusiveC14nWithComments",
            "EnvelopedSignature", "StrTransform", "Psha1KeyDerivation", "Psha1KeyDerivationDec2005", "TlsSspiKeyWrap", "WindowsSspiKeyWrap"];

        var unknown = await UnknownConstants("System.IdentityModel.Tokens.SecurityAlgorithms", Net48IdentityModel);
        unknown.UnionWith(await UnknownConstants("Microsoft.IdentityModel.Tokens.SecurityAlgorithms", IdentityModelTokens));
        unknown.UnionWith(await UnknownConstants("Microsoft.IdentityModel.Tokens.SecurityAlgorithms", IdentityModelTokens5));

        Assert.Empty(unknown.Except(expected));
    }

    private static async Task<HashSet<string>> UnknownConstants(string type, ReferenceAssemblies references)
    {
        var compilation = Microsoft.CodeAnalysis.CSharp.CSharpCompilation.Create(
            "Constants", references: await references.ResolveAsync(LanguageNames.CSharp, CancellationToken.None));
        var names = ApiCatalog.Rows.Single(row => row.Type == type && row.Role == ApiRole.AlgorithmConstant).Names!;
        return compilation.GetTypeByMetadataName(type)!.GetMembers().OfType<IFieldSymbol>()
            .Where(field => field is { IsConst: true, ConstantValue: string value } && names.Find(value).Count == 0)
            .Select(field => field.Name)
            .ToHashSet();
    }
}
