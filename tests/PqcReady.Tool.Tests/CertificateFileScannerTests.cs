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
    public void Reads_a_pfx_with_an_empty_password()
    {
        using var certificate = Rsa2048();
        var record = ScanSingle("empty.pfx", certificate.Export(X509ContentType.Pfx, string.Empty));

        Assert.Equal(new AlgorithmUse("RSA", KeySizeBits: 2048), record.PublicKey);
        Assert.Null(record.Problem);
    }

    [Fact]
    public void A_pfx_that_is_not_pkcs12_is_unreadable_not_password_protected()
    {
        var record = ScanSingle("text.pfx", "this is not a PKCS#12 file"u8.ToArray());

        Assert.Equal("PKCS12", record.Format);
        Assert.Equal(CertificateFileScanner.Unreadable, record.Problem);
    }

    [Fact]
    public void An_empty_pfx_is_unreadable() =>
        Assert.Equal(CertificateFileScanner.Unreadable, ScanSingle("empty.p12", []).Problem);

    [Fact]
    public void A_truncated_pfx_is_unreadable_not_password_protected()
    {
        using var certificate = Rsa2048();
        var pfx = certificate.Export(X509ContentType.Pfx, "secret");

        Assert.Equal(CertificateFileScanner.Unreadable, ScanSingle("truncated.pfx", pfx[..(pfx.Length / 2)]).Problem);
    }

    [Fact]
    public void A_pfx_whose_certificate_cannot_be_described_is_unreadable_not_password_protected()
    {
        // An RSA certificate whose public key does not decode: the PFX opens without a password, the key does not.
        using var signer = RSA.Create(2048);
        var brokenKey = new PublicKey(new Oid(AlgorithmOids.Rsa), new AsnEncodedData([0x05, 0x00]), new AsnEncodedData([0x01, 0x02, 0x03]));
        var request = new CertificateRequest(new X500DistinguishedName("CN=broken.test"), brokenKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var broken = request.Create(
            new X500DistinguishedName("CN=signer.test"),
            X509SignatureGenerator.CreateForRSA(signer, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30),
            [1, 2, 3, 4]);
        var pfx = new X509Certificate2Collection(broken).Export(X509ContentType.Pfx)!;

        var record = ScanSingle("broken.pfx", pfx);

        Assert.Equal("PKCS12", record.Format);
        Assert.Equal(CertificateFileScanner.Unreadable, record.Problem);
    }

    [Fact]
    public void A_certificate_file_over_the_size_cap_is_not_read()
    {
        var path = temp.File("huge.pem");
        using (var file = File.Create(path))
        {
            file.SetLength(CandidateFile.MaxBytes + 1);
        }

        Assert.Throws<FileTooLargeException>(() => CertificateFileScanner.Scan(path, new FindingLocation("huge.pem")));
    }

    [Fact]
    public void A_pfx_over_the_size_cap_is_not_read()
    {
        var path = temp.File("huge.pfx");
        using (var file = File.Create(path))
        {
            file.SetLength(1L << 32);
        }

        Assert.Throws<FileTooLargeException>(() => CertificateFileScanner.Scan(path, new FindingLocation("huge.pfx")));
    }

    [Fact]
    public void A_certificate_file_exactly_at_the_size_cap_is_read()
    {
        var path = temp.File("big.der");
        using (var file = File.Create(path))
        {
            file.SetLength(CandidateFile.MaxBytes);
        }

        Assert.Equal(CertificateFileScanner.Unreadable, Assert.Single(CertificateFileScanner.Scan(path, new FindingLocation("big.der"))).Problem);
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

        Assert.Equal([RuleIds.PQC002, RuleIds.PQC010, RuleIds.PQC011], findings.Select(f => f.RuleId));
        Assert.All(findings, f => Assert.Equal(FindingOrigin.Certificate, f.Origin));
        Assert.Equal(FindingSeverity.Warning, findings[0].Severity);
        Assert.Equal(FindingSeverity.Info, findings[1].Severity);
    }

    [Fact]
    public void Sha256_signature_on_an_ec_certificate_gives_pqc011_for_sha2()
    {
        using var certificate = Ecdsa(ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);
        var record = ScanSingle("ec.crt", certificate.Export(X509ContentType.Cert));
        var factory = new FileFindingFactory(new Dictionary<string, FindingSeverity> { [RuleIds.PQC011] = FindingSeverity.Hidden });

        var findings = factory.ForCertificate(record);

        Assert.Equal([RuleIds.PQC002, RuleIds.PQC012, RuleIds.PQC011], findings.Select(f => f.RuleId));
        var hash = findings[2];
        Assert.Equal(new AlgorithmUse("SHA-2", HashOutputBits: 256), hash.Use);
        Assert.Equal(Classification.NotCnsa1, hash.Classification);
        Assert.Equal(FindingSeverity.Hidden, hash.Severity);
        Assert.Equal(new FindingLocation("ec.crt"), hash.Location);
        Assert.Equal(FindingOrigin.Certificate, hash.Origin);
    }

    [Fact]
    public void Sha384_signature_gives_no_hash_finding()
    {
        using var certificate = Ecdsa(ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384);
        var record = ScanSingle("ec384.crt", certificate.Export(X509ContentType.Cert));

        var findings = new FileFindingFactory(new Dictionary<string, FindingSeverity>()).ForCertificate(record);

        Assert.DoesNotContain(findings, f => f.RuleId == RuleIds.PQC011);
    }

    [Fact]
    public void Sha1_signature_is_classified_as_sha1()
    {
        var record = new CertificateRecord(
            new FindingLocation("old.crt"), "DER", PublicKey: new AlgorithmUse("RSA", KeySizeBits: 3072),
            Signature: AlgorithmOids.Signature("1.2.840.113549.1.1.5"));

        var hash = Assert.Single(new FileFindingFactory(new Dictionary<string, FindingSeverity>()).ForCertificate(record), f => f.RuleId == RuleIds.PQC011);

        Assert.Equal(new AlgorithmUse("SHA-1", HashOutputBits: 160), hash.Use);
    }

    [Fact]
    public void Pss_signature_without_a_fixed_hash_gives_no_hash_finding()
    {
        var record = new CertificateRecord(
            new FindingLocation("pss.crt"), "DER", PublicKey: new AlgorithmUse("RSA", KeySizeBits: 3072),
            Signature: AlgorithmOids.Signature("1.2.840.113549.1.1.10"));

        Assert.DoesNotContain(new FileFindingFactory(new Dictionary<string, FindingSeverity>()).ForCertificate(record), f => f.RuleId == RuleIds.PQC011);
    }
}
