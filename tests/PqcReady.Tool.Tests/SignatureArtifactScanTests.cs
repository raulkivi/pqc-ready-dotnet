using PqcReady.Core;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class SignatureArtifactScanTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private static SignatureArtifactScan Scan() => new(new FileFindingFactory(new Dictionary<string, FindingSeverity>()));

    private string WriteSignedDll(string relative)
    {
        using var chain = TestChain.Build(KeySpec.Rsa(2048), KeySpec.Rsa(2048), KeySpec.Rsa(2048));
        var path = temp.File(relative);
        File.WriteAllBytes(path, SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(chain)));
        return path;
    }

    [Fact]
    public void A_signed_dll_gives_its_chain_and_the_certificate_and_digest_findings_at_the_relative_path()
    {
        var dll = WriteSignedDll("bin/App.dll");

        var result = Scan().Scan([dll], temp.Path);

        Assert.Equal(3, result.Certificates.Count);
        Assert.All(result.Certificates, c => Assert.Equal("bin/App.dll", c.Location.Path));
        Assert.Empty(result.Keys);
        Assert.Empty(result.Warnings);
        Assert.Contains(result.Findings, f => f.RuleId == RuleIds.PQC002 && f.Location.Path == "bin/App.dll");
        var digest = Assert.Single(result.Findings, f => f.Origin == FindingOrigin.Signature);
        Assert.Equal(RuleIds.PQC011, digest.RuleId);
        Assert.StartsWith("Authenticode signature: ", digest.Finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_malformed_certificate_table_is_a_warning_and_gives_no_certificates()
    {
        var path = temp.File("bin/Bad.dll");
        var table = SignedFixtures.RawEntry(0xFFFFFF, SignedFixtures.Pkcs7SignedData, [1, 2, 3]);
        File.WriteAllBytes(path, SignedFixtures.PeWithCertificateTable(SignedFixtures.RealPe(), table));

        var result = Scan().Scan([path], temp.Path);

        Assert.Empty(result.Certificates);
        Assert.Equal(["bin/Bad.dll: unreadable signature"], result.Warnings);
    }

    [Fact]
    public void A_file_that_cannot_be_read_is_a_warning()
    {
        var result = Scan().Scan([Path.Combine(temp.Path, "gone.dll")], temp.Path);

        Assert.Equal(["gone.dll: unreadable"], result.Warnings);
        Assert.Empty(result.Certificates);
    }
}
