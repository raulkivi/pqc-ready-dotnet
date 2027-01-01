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

    private const string Request = "var r = new CertificateRequest(\"CN=a\", {0}, HashAlgorithmName.SHA256, {1});";
    private const string RsaPadding = "RSASignaturePadding.Pkcs1";

    [Theory]
    [InlineData("var k = RSA.Create(3072);", "3072")]
    [InlineData("var k = new RSACryptoServiceProvider(2048);", "2048")]
    [InlineData("var k = RSA.Create(); k.KeySize = 4096;", "4096")]
    public async Task Pqc001_carries_a_constant_key_size(string body, string bits) =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, body, Net80),
            (P.KeySizeBits, bits));

    [Fact]
    public async Task Pqc007_carries_the_catalog_properties_and_a_constant_key_size() =>
        AssertProperties(
            await PropertiesOf<DsaAnalyzer>(RuleIds.PQC007, "var k = DSA.Create(2048);", Net80),
            (P.Algorithm, "DSA"),
            (P.KeySizeBits, "2048"),
            (P.Classification, nameof(Classification.QuantumVulnerable)),
            (P.CitationDocument, Sources.UsgFollowUpStatement),
            (P.CitationTable, "Most vulnerable, mitigate immediately"),
            (P.CitationRow, "DSA (Digital Signature Algorithm)"));

    [Theory]
    [InlineData(nameof(Net48), "1024")]
    [InlineData(nameof(Net80), "2048")]
    public async Task Pqc010_RsaCreateDefault_FollowsTheFramework(string framework, string bits)
    {
        var properties = await PropertiesOf<RsaKeySizeAnalyzer>(
            RuleIds.PQC010, "var k = RSA.Create();", framework == nameof(Net48) ? Net48 : Net80);
        AssertProperties(properties, (P.KeySizeBits, bits), (P.KeySizeSource, "default"));
    }

    [Theory]
    [InlineData("var k = RSA.Create(); k.ImportFromPem(\"x\");")]
    [InlineData("var k = RSA.Create(); k.KeySize = 2048; k.KeySize = 3072;")]
    [InlineData("int n = Environment.ProcessorCount; var k = RSA.Create(n);")]
    public async Task Pqc001_without_a_constant_key_size_has_no_key_size_property(string body)
    {
        var properties = await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, "using System; " + body, Net80);
        Assert.False(properties.ContainsKey(P.KeySizeBits));
    }

    [Theory]
    [InlineData("var k = RSA.Create();", "2048")]
    [InlineData("var k = new RSACryptoServiceProvider();", "1024")]
    public async Task Pqc001_carries_a_type_default_key_size_with_its_source(string body, string bits) =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, body, Net80),
            (P.KeySizeBits, bits),
            (P.KeySizeSource, AlgorithmUse.TypeDefault));

    [Fact]
    public async Task Pqc001_with_a_constant_key_size_has_no_key_size_source()
    {
        var properties = await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, "var k = RSA.Create(3072);", Net80);
        Assert.False(properties.ContainsKey(P.KeySizeSource));
    }

    [Fact]
    public async Task Pqc010_carries_a_type_default_key_size_with_its_source() =>
        AssertProperties(
            await PropertiesOf<RsaKeySizeAnalyzer>(RuleIds.PQC010, "var r = RSA.Create();", Net80),
            (P.KeySizeBits, "2048"),
            (P.KeySizeSource, AlgorithmUse.TypeDefault));

    [Fact]
    public async Task Pqc001_carries_the_curve_of_an_ecdsa_creation() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, "var e = ECDsa.Create(ECCurve.NamedCurves.nistP384);", Net80),
            (P.Curve, "P-384"));

    [Fact]
    public async Task Pqc001_carries_the_curve_of_ec_parameters_for_the_creating_algorithm() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(
                RuleIds.PQC001, "var e = ECDiffieHellman.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256 });", Net80),
            (P.Algorithm, "ECDH"),
            (P.Curve, "P-256"));

    [Theory]
    [InlineData("var e = new ECDsaCng(256);", "P-256")]
    [InlineData("var e = new ECDiffieHellmanOpenSsl(384);", "P-384")]
    [InlineData("var curve = ECCurve.NamedCurves.nistP521; var e = ECDsa.Create(curve);", "P-521")]
    public async Task Pqc001_carries_the_curve_of_a_key_size_or_local_curve(string body, string curve) =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, body, Net80),
            (P.Curve, curve));

    [Fact]
    public async Task Pqc001_without_a_curve_has_no_curve_property()
    {
        var properties = await PropertiesOf<QuantumVulnerableAsymmetricAlgorithmAnalyzer>(RuleIds.PQC001, "var e = ECDsa.Create();", Net80);
        Assert.False(properties.ContainsKey(P.Curve));
    }

    [Fact]
    public async Task Pqc002_carries_the_key_size_of_a_local_rsa_key() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableCertificateKeyAnalyzer>(
                RuleIds.PQC002, "using var rsa = RSA.Create(2048); " + string.Format(Request, "rsa", RsaPadding), Net80),
            (P.Algorithm, "RSA"),
            (P.KeySizeBits, "2048"));

    [Fact]
    public async Task Pqc002_carries_the_curve_of_a_local_ecdsa_key() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableCertificateKeyAnalyzer>(
                RuleIds.PQC002, "using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384); " + "var r = new CertificateRequest(\"CN=a\", key, HashAlgorithmName.SHA384);", Net80),
            (P.Algorithm, "ECDSA"),
            (P.Curve, "P-384"));

    [Fact]
    public async Task Pqc002_carries_the_key_size_of_an_inline_key() =>
        AssertProperties(
            await PropertiesOf<QuantumVulnerableCertificateKeyAnalyzer>(
                RuleIds.PQC002, string.Format(Request, "RSA.Create(3072)", RsaPadding), Net80),
            (P.KeySizeBits, "3072"));

    [Theory]
    [InlineData("var rsa = RSA.Create(); rsa.ImportFromPem(\"x\");")]
    [InlineData("var rsa = RSA.Create(2048); rsa = RSA.Create(4096);")]
    [InlineData("RSA rsa = RSA.Create(2048); rsa ??= RSA.Create(4096);")]
    [InlineData("var rsa = RSA.Create(2048); Replace(out rsa); static void Replace(out RSA r) => r = RSA.Create(4096);")]
    [InlineData("var rsa = RSA.Create(2048); (rsa, var other) = (RSA.Create(4096), 1);")]
    public async Task Pqc002_with_an_unknown_key_size_has_no_key_size_property(string declaration)
    {
        var properties = await PropertiesOf<QuantumVulnerableCertificateKeyAnalyzer>(
            RuleIds.PQC002, declaration + " " + string.Format(Request, "rsa", RsaPadding), Net80);
        Assert.False(properties.ContainsKey(P.KeySizeBits));
    }

    [Fact]
    public async Task Pqc003_carries_the_algorithm() =>
        AssertProperties(
            await PropertiesOf<EdDsaAnalyzer>(RuleIds.PQC003, "var r = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();", EdDsaPackages),
            (P.Algorithm, "EdDSA"),
            (P.Classification, nameof(Classification.QuantumVulnerable)));

    [Fact]
    public async Task Pqc006_carries_the_algorithm_and_no_nist_dates()
    {
        var properties = await PropertiesOf<X25519X448Analyzer>(RuleIds.PQC006, "var r = new Org.BouncyCastle.Crypto.Agreement.X448Agreement();", EdDsaPackages);

        AssertProperties(
            properties,
            (P.Algorithm, "X448"),
            (P.Family, "ECDH"),
            (P.Primitive, nameof(Primitive.KeyEstablishment)),
            (P.Classification, nameof(Classification.QuantumVulnerable)),
            (P.CitationDocument, Sources.CnssPolicy15),
            (P.CitationTable, "CNSA 1.0"),
            (P.CitationRow, "ECDH P-384"));
        Assert.False(properties.ContainsKey(P.DeprecatedAfter));
        Assert.False(properties.ContainsKey(P.DisallowedAfter));
    }

    [Fact]
    public async Task Pqc008_cites_the_joint_statement_and_no_nist_dates()
    {
        var properties = await PropertiesOf<PairingAnalyzer>(
            RuleIds.PQC008, "var ok = CkzgLib.Ckzg.VerifyKzgProof(default, default, default, default, default);", PairingAnalyzerTests.Packages);

        AssertProperties(
            properties,
            (P.Algorithm, "Pairing"),
            (P.Family, "pairing-based"),
            (P.Primitive, nameof(Primitive.Other)),
            (P.Classification, nameof(Classification.QuantumVulnerable)),
            (P.CitationDocument, Sources.UsgFollowUpStatement),
            (P.CitationTable, "Most vulnerable, mitigate immediately"),
            (P.CitationRow, "Elliptic Curve Pairing-based cryptography"));
        Assert.False(properties.ContainsKey(P.DeprecatedAfter));
        Assert.False(properties.ContainsKey(P.DisallowedAfter));
    }

    [Fact]
    public async Task Pqc015_cites_the_joint_statement_and_no_nist_dates()
    {
        var properties = await PropertiesOf<DeprecatedDhGroupAnalyzer>(RuleIds.PQC015, "var g = Org.BouncyCastle.Crypto.Agreement.DHStandardGroups.rfc5114_2048_256;", BouncyCastle18);

        AssertProperties(
            properties,
            (P.Algorithm, "DH-Group-24"),
            (P.Family, "FFDH"),
            (P.Primitive, nameof(Primitive.KeyEstablishment)),
            (P.Classification, nameof(Classification.QuantumVulnerable)),
            (P.CitationDocument, Sources.UsgFollowUpStatement),
            (P.CitationTable, "Most vulnerable, mitigate immediately"),
            (P.CitationRow, "Deprecated Diffie-Hellman groups (such as IKE groups 22, 23 and 24)"));
        Assert.False(properties.ContainsKey(P.DeprecatedAfter));
        Assert.False(properties.ContainsKey(P.DisallowedAfter));
    }

    [Theory]
    [InlineData("SslProtocols.Tls12", "TLS", "1.2")]
    [InlineData("SslProtocols.Ssl3", "TLS", "SSL 3.0")]
    [InlineData("SslProtocols.Default", "TLS", "SSL 3.0 | TLS 1.0")]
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
            (P.Classification, nameof(Classification.NotCnsa1)),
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
            (P.Classification, nameof(Classification.NotCnsa1)),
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

    [Fact]
    public async Task Pqc011_carries_sha3_as_not_cnsa2() =>
        AssertProperties(
            await PropertiesOf<HashStrengthAnalyzer>(RuleIds.PQC011, "var h = SHA3_384.HashData(new byte[1]);", Net80),
            (P.Algorithm, "SHA-3"),
            (P.Classification, nameof(Classification.NotCnsa2)),
            (P.HashOutputBits, "384"));

    [Fact]
    public async Task Pqc021_carries_slh_dsa_as_not_cnsa2() =>
        AssertProperties(
            await PropertiesOf<PqcParameterSetAnalyzer>(RuleIds.PQC021, "var k = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake256f);", Net100),
            (P.Algorithm, "SLH-DSA"),
            (P.Classification, nameof(Classification.NotCnsa2)),
            (P.ParameterSet, "SLH-DSA-SHAKE-256f"));
}
