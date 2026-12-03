using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using PqcReady.Analyzers.Rules;
using PqcReady.Core;
using static PqcReady.Analyzers.Tests.AnalyzerVerifier;
using P = PqcReady.Core.DiagnosticProperties;

namespace PqcReady.Analyzers.Tests;

/// <summary>Every analyzer attaches the structured properties the tool reads, with the parameters it extracted.</summary>
public class DiagnosticPropertiesTests
{
    private const string Usings = "#pragma warning disable SYSLIB5006\nusing System.Security.Authentication;\nusing System.Security.Cryptography;\nusing System.Security.Cryptography.X509Certificates;\n";

    private static async Task<IReadOnlyDictionary<string, string?>> PropertiesOf<TAnalyzer>(string ruleId, string body, ReferenceAssemblies references)
        where TAnalyzer : DiagnosticAnalyzer, new()
    {
        var diagnostics = await AnalyzerRun.DiagnosticsAsync<TAnalyzer>(Usings + "class C { void M() { " + body + " } }", references);
        return diagnostics.Single(d => d.Id == ruleId).Properties;
    }

    private static void AssertProperties(IReadOnlyDictionary<string, string?> actual, params (string Key, string Value)[] expected)
    {
        foreach (var (key, value) in expected)
        {
            Assert.True(actual.TryGetValue(key, out var found), $"missing {key}");
            Assert.Equal(value, found);
        }

        Assert.False(string.IsNullOrEmpty(actual[P.CitationDocument]));
    }

    [Fact]
    public async Task Pqc001_carries_algorithm_classification_citation_and_dates() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, "var e = ECDsa.Create();", Net80),
            (P.Algorithm, "ECDSA"),
            (P.Classification, nameof(Classification.QuantumVulnerable)),
            (P.DeprecatedAfter, "2030"),
            (P.DisallowedAfter, "2035"));

    [Fact]
    public async Task Pqc002_carries_the_key_algorithm() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableCertificateKeyAnalyzer>(
                RuleIds.PQC002,
                "var r = new CertificateRequest(\"CN=a\", RSA.Create(), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);",
                Net80),
            (P.Algorithm, "RSA"),
            (P.Classification, nameof(Classification.QuantumVulnerable)));

    [Fact]
    public async Task Pqc003_carries_the_algorithm() =>
        AssertProperties(
            await PropertiesOf<EdDsaAnalyzer>(RuleIds.PQC003, "var r = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();", EdDsaPackages),
            (P.Algorithm, "EdDSA"),
            (P.Classification, nameof(Classification.QuantumVulnerable)));

    [Theory]
    [InlineData("SslProtocols.Tls12", "TLS", "1.2")]
    [InlineData("SslProtocols.Ssl3", "TLS", "SSL 3.0")]
    public async Task Pqc004_carries_the_real_protocol_label(string field, string algorithm, string version) =>
        AssertProperties(
            await PropertiesOf<LegacyTlsProtocolAnalyzer>(RuleIds.PQC004, $"var p = {field};", Net80),
            (P.Algorithm, algorithm),
            (P.Classification, nameof(Classification.LegacyTls)),
            (P.ProtocolVersion, version));

    [Fact]
    public async Task Pqc010_carries_the_rsa_key_size() =>
        AssertProperties(
            await PropertiesOf<RsaKeySizeAnalyzer>(RuleIds.PQC010, "var r = RSA.Create(2048);", Net80),
            (P.Algorithm, "RSA"),
            (P.Classification, nameof(Classification.NotCnsa1)),
            (P.KeySizeBits, "2048"));

    [Fact]
    public async Task Pqc011_carries_the_hash_output_bits() =>
        AssertProperties(
            await PropertiesOf<HashStrengthAnalyzer>(RuleIds.PQC011, "var h = SHA256.HashData(new byte[1]);", Net80),
            (P.Algorithm, "SHA-2"),
            (P.Classification, nameof(Classification.NotCnsa2)),
            (P.HashOutputBits, "256"));

    [Fact]
    public async Task Pqc012_carries_the_curve() =>
        AssertProperties(
            await PropertiesOf<EccCurveAnalyzer>(RuleIds.PQC012, "var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);", Net80),
            (P.Algorithm, "ECDSA"),
            (P.Classification, nameof(Classification.NotCnsa1)),
            (P.Curve, "P-256"));

    [Fact]
    public async Task Pqc013_carries_the_aes_key_size() =>
        AssertProperties(
            await PropertiesOf<AesKeySizeAnalyzer>(RuleIds.PQC013, "var a = Aes.Create(); a.KeySize = 128;", Net80),
            (P.Algorithm, "AES"),
            (P.Classification, nameof(Classification.NotCnsa2)),
            (P.KeySizeBits, "128"));

    [Fact]
    public async Task Pqc020_carries_the_inventory_algorithm() =>
        AssertProperties(
            await PropertiesOf<PqcAlgorithmInventoryAnalyzer>(RuleIds.PQC020, "var k = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);", Net100),
            (P.Algorithm, "ML-DSA"),
            (P.Classification, nameof(Classification.PqcInventory)),
            (P.ParameterSet, "ML-DSA-87"));

    [Fact]
    public async Task Pqc021_carries_the_parameter_set() =>
        AssertProperties(
            await PropertiesOf<PqcParameterSetAnalyzer>(RuleIds.PQC021, "var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem512);", Net100),
            (P.Algorithm, "ML-KEM"),
            (P.Classification, nameof(Classification.PqcBelowCnsa2)),
            (P.ParameterSet, "ML-KEM-512"));
}
