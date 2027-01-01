using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class FileFindingFactorySignatureTests
{
    private static readonly FindingLocation Location = new("bin/App.dll");
    private static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);

    private static FileFindingFactory Factory() => new(new Dictionary<string, FindingSeverity>());

    [Fact]
    public void Authenticode_digest_below_sha384_gives_one_pqc011_finding_with_the_signature_prefix()
    {
        var record = new SignatureRecord(Location, SignatureFileScanner.Authenticode, Sha256);

        var finding = Assert.Single(Factory().ForSignature(record));

        Assert.Equal(RuleIds.PQC011, finding.RuleId);
        Assert.StartsWith("Authenticode signature: ", finding.Finding.Message);
        Assert.Equal(FindingOrigin.Signature, finding.Origin);
        Assert.Equal(Location, finding.Location);
        Assert.Equal(Sha256, finding.Use);
    }

    [Fact]
    public void Package_signature_message_uses_the_package_prefix()
    {
        var record = new SignatureRecord(Location, SignatureFileScanner.PackageSignature, Sha256);

        var finding = Assert.Single(Factory().ForSignature(record));

        Assert.StartsWith("Package signature: ", finding.Finding.Message);
    }

    [Fact]
    public void Sha384_digest_is_only_an_inventory_entry()
    {
        var record = new SignatureRecord(Location, SignatureFileScanner.Authenticode, new AlgorithmUse("SHA-2", HashOutputBits: 384));

        Assert.Equal(Classification.CnsaApproved, Assert.Single(Factory().ForSignature(record)).Classification);
    }

    [Fact]
    public void Sha1_digest_gives_one_pqc011_finding()
    {
        var record = new SignatureRecord(Location, SignatureFileScanner.Authenticode, new AlgorithmUse("SHA-1", HashOutputBits: 160));

        var finding = Assert.Single(Factory().ForSignature(record));

        Assert.Equal(RuleIds.PQC011, finding.RuleId);
    }

    [Fact]
    public void Signature_without_a_digest_gives_no_findings()
    {
        var record = new SignatureRecord(Location, SignatureFileScanner.Authenticode);

        Assert.Empty(Factory().ForSignature(record));
    }

    [Fact]
    public void Unreadable_signature_gives_no_findings()
    {
        var record = new SignatureRecord(Location, SignatureFileScanner.Authenticode, Problem: "unreadable");

        Assert.Empty(Factory().ForSignature(record));
    }

    // Certificates and key files take their severity from the analyzers, so DSA is an error there too.
    [Fact]
    public void A_dsa_certificate_key_is_pqc007_at_error_severity()
    {
        var factory = new FileFindingFactory(AnalyzerDiscovery.DefaultSeverities(AnalyzerDiscovery.FromPqcReadyAnalyzers()));
        var certificate = new CertificateRecord(Location, "PEM", PublicKey: new AlgorithmUse("DSA", KeySizeBits: 2048));

        var finding = Assert.Single(factory.ForCertificate(certificate));

        Assert.Equal(RuleIds.PQC007, finding.RuleId);
        Assert.Equal(FindingSeverity.Error, finding.Severity);
        Assert.StartsWith("Certificate key: ", finding.Finding.Message);
    }

    [Fact]
    public void A_dsa_key_file_is_pqc007_at_error_severity()
    {
        var factory = new FileFindingFactory(AnalyzerDiscovery.DefaultSeverities(AnalyzerDiscovery.FromPqcReadyAnalyzers()));
        var key = new KeyRecord(Location, KeyKind.PublicKey, "PEM", new AlgorithmUse("DSA", KeySizeBits: 2048));

        var finding = Assert.Single(factory.ForKey(key));

        Assert.Equal(RuleIds.PQC007, finding.RuleId);
        Assert.Equal(FindingSeverity.Error, finding.Severity);
    }
}
