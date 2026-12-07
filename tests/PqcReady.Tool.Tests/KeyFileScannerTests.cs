using System.Security.Cryptography;
using PqcReady.Core;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>Keys are generated per test in a temp directory; none are committed.</summary>
public sealed class KeyFileScannerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private IReadOnlyList<KeyRecord> Scan(string name, string content)
    {
        var path = temp.File(name);
        File.WriteAllText(path, content);
        return KeyFileScanner.Scan(path, new FindingLocation(name));
    }

    [Fact]
    public void A_key_file_over_the_size_cap_is_not_read()
    {
        var path = temp.File("huge.key");
        using (var file = File.Create(path))
        {
            file.SetLength(CandidateFile.MaxBytes + 1);
        }

        Assert.Throws<FileTooLargeException>(() => KeyFileScanner.Scan(path, new FindingLocation("huge.key")));
    }

    [Fact]
    public void Reads_an_rsa_2048_private_key()
    {
        using var key = RSA.Create(2048);
        var record = Assert.Single(Scan("legacy.key", key.ExportPkcs8PrivateKeyPem()));

        Assert.Equal(KeyKind.PrivateKey, record.Kind);
        Assert.Equal("PEM", record.Format);
        Assert.Equal(new AlgorithmUse("RSA", KeySizeBits: 2048), record.Use);
    }

    [Fact]
    public void Reads_a_pkcs1_rsa_public_key()
    {
        using var key = RSA.Create(2048);
        var record = Assert.Single(Scan("legacy.pub", key.ExportRSAPublicKeyPem()));

        Assert.Equal(KeyKind.PublicKey, record.Kind);
        Assert.Equal(new AlgorithmUse("RSA", KeySizeBits: 2048), record.Use);
    }

    [Fact]
    public void Reads_a_p384_ec_private_key()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var record = Assert.Single(Scan("ec.pem", key.ExportECPrivateKeyPem()));

        Assert.Equal(new AlgorithmUse("ECDSA", Curve: "P-384"), record.Use);
    }

    [Fact]
    public void Reads_an_ml_dsa_87_public_key_when_the_platform_supports_it()
    {
        if (!MLDsa.IsSupported)
        {
            return;
        }

        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        // The ML-DSA key formats are experimental in .NET 10 (SYSLIB5006); the test only needs a valid file.
#pragma warning disable SYSLIB5006
        var pem = key.ExportSubjectPublicKeyInfoPem();
#pragma warning restore SYSLIB5006
        var record = Assert.Single(Scan("signer.pub", pem));

        Assert.Equal(new AlgorithmUse("ML-DSA", ParameterSet: "ML-DSA-87"), record.Use);
    }

    [Fact]
    public void Records_an_encrypted_private_key_without_reading_it()
    {
        using var key = RSA.Create(2048);
        var pem = key.ExportEncryptedPkcs8PrivateKeyPem("secret", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));
        var record = Assert.Single(Scan("locked.key", pem));

        Assert.Equal(KeyFileScanner.PasswordProtected, record.Problem);
        Assert.Null(record.Use);
    }

    [Fact]
    public void Records_an_unsupported_key_file_format()
    {
        var record = Assert.Single(Scan("id.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample comment"));

        Assert.Equal(KeyFileScanner.UnsupportedFormat, record.Problem);
        Assert.Equal(KeyKind.PublicKey, record.Kind);
    }

    [Fact]
    public void Ignores_certificates_in_a_pem_file()
    {
        using var key = RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=x", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));

        Assert.Empty(Scan("cert.pem", certificate.ExportCertificatePem()));
    }

    [Fact]
    public void Key_finding_is_classified_by_the_shared_classifier()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var record = Assert.Single(Scan("ec.key", key.ExportPkcs8PrivateKeyPem()));

        var findings = new FileFindingFactory(new Dictionary<string, FindingSeverity>()).ForKey(record);

        Assert.Equal([RuleIds.PQC001, RuleIds.PQC012], findings.Select(f => f.RuleId));
    }

    [Fact]
    public void Never_keeps_key_material()
    {
        using var key = RSA.Create(2048);
        var pem = key.ExportPkcs8PrivateKeyPem();
        var record = Assert.Single(Scan("legacy.key", pem));
        var body = pem.Split('\n')[1];

        Assert.DoesNotContain(body, record.ToString(), StringComparison.Ordinal);
    }
}
