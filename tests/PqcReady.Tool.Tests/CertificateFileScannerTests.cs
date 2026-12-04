using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcReady.Core;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>Certificates are generated per test in a temp directory; none are committed.</summary>
public sealed class CertificateFileScannerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private static X509Certificate2 Rsa2048()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=rsa.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static X509Certificate2 Ecdsa(ECCurve curve, HashAlgorithmName hash)
    {
        using var key = ECDsa.Create(curve);
        var request = new CertificateRequest("CN=ec.test", key, hash);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private CertificateRecord ScanSingle(string name, byte[] content)
    {
        var path = temp.File(name);
        File.WriteAllBytes(path, content);
        return Assert.Single(CertificateFileScanner.Scan(path, new FindingLocation(name)));
    }

    [Fact]
    public void Reads_rsa_2048_from_pem()
    {
        using var certificate = Rsa2048();
        var record = ScanSingle("rsa.pem", System.Text.Encoding.ASCII.GetBytes(certificate.ExportCertificatePem()));

        Assert.Equal("PEM", record.Format);
        Assert.Equal(new AlgorithmUse("RSA", KeySizeBits: 2048), record.PublicKey);
        Assert.Equal("SHA256withRSA", record.Signature!.Name);
        Assert.Equal("RSASSA-PKCS1", record.Signature.Family);
        Assert.Equal("CN=rsa.test", record.Subject);
        Assert.Equal("CN=rsa.test", record.Issuer);
        Assert.Equal(certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(), record.Sha256Fingerprint);
        Assert.Equal(TimeSpan.Zero, record.NotAfter!.Value.Offset);
        Assert.Null(record.Problem);
    }

    [Fact]
    public void Reads_p256_from_der()
    {
        using var certificate = Ecdsa(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);
        var record = ScanSingle("ec.der", certificate.Export(X509ContentType.Cert));

        Assert.Equal("DER", record.Format);
        Assert.Equal(new AlgorithmUse("ECDSA", Curve: "P-256"), record.PublicKey);
        Assert.Equal("SHA256withECDSA", record.Signature!.Name);
    }

    [Fact]
    public void Reads_p384_from_a_passwordless_pfx_without_exposing_the_key()
    {
        using var certificate = Ecdsa(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384);
        var record = ScanSingle("ec.pfx", certificate.Export(X509ContentType.Pfx));

        Assert.Equal("PKCS12", record.Format);
        Assert.Equal(new AlgorithmUse("ECDSA", Curve: "P-384"), record.PublicKey);
        Assert.Equal("SHA384withECDSA", record.Signature!.Name);
        Assert.True(record.HasPrivateKey);
    }

    [Fact]
    public void Records_a_password_protected_pfx()
    {
        using var certificate = Rsa2048();
        var record = ScanSingle("locked.p12", certificate.Export(X509ContentType.Pfx, "secret"));

        Assert.Equal(CertificateFileScanner.PasswordProtected, record.Problem);
        Assert.Null(record.PublicKey);
    }

    [Fact]
    public void Reads_every_certificate_in_a_pem_bundle()
    {
        using var first = Rsa2048();
        using var second = Ecdsa(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384);
        var path = temp.File("bundle.crt");
        File.WriteAllText(path, first.ExportCertificatePem() + "\n" + second.ExportCertificatePem());

        var records = CertificateFileScanner.Scan(path, new FindingLocation("bundle.crt"));

        Assert.Equal(["RSA", "ECDSA"], records.Select(r => r.PublicKey!.Algorithm));
    }

    [Fact]
    public void Ignores_a_pem_file_with_only_a_key()
    {
        using var key = RSA.Create(2048);
        var path = temp.File("only-key.pem");
        File.WriteAllText(path, key.ExportSubjectPublicKeyInfoPem());

        Assert.Empty(CertificateFileScanner.Scan(path, new FindingLocation("only-key.pem")));
    }

    [Fact]
    public void Certificate_finding_uses_pqc002_and_keeps_parameter_findings()
    {
        using var certificate = Rsa2048();
        var record = ScanSingle("rsa.cer", certificate.Export(X509ContentType.Cert));
        var factory = new FileFindingFactory(new Dictionary<string, FindingSeverity> { [RuleIds.PQC010] = FindingSeverity.Info });

        var findings = factory.ForCertificate(record);

        Assert.Equal([RuleIds.PQC002, RuleIds.PQC010], findings.Select(f => f.RuleId));
        Assert.All(findings, f => Assert.Equal(FindingOrigin.Certificate, f.Origin));
        Assert.Equal(FindingSeverity.Warning, findings[0].Severity);
        Assert.Equal(FindingSeverity.Info, findings[1].Severity);
    }
}
