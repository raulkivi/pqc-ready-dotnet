using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PqcReady.Core;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>Certificates and signatures are generated per test; nothing is committed.</summary>
public sealed class SignatureFileScannerTests : IDisposable
{
    private const string Sha384Oid = "2.16.840.1.101.3.4.2.2";

    // Generating RSA keys is the slow part, so one mixed chain serves the tests that only read it.
    private static readonly Lazy<TestChain> SharedMixedChain = new(() =>
        TestChain.Build(KeySpec.Rsa(3072), KeySpec.P384, KeySpec.Rsa(2048)));

    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private static TestChain Mixed => SharedMixedChain.Value;

    private static string Fingerprint(X509Certificate2 certificate) =>
        certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

    private SignatureScanResult Scan(string name, byte[] content)
    {
        var path = temp.File(name);
        File.WriteAllBytes(path, content);
        return SignatureFileScanner.Scan(path, new FindingLocation(name));
    }

    private static void AssertEmpty(SignatureScanResult result)
    {
        Assert.Empty(result.Signatures);
        Assert.Empty(result.Certificates);
    }

    private static void AssertChain(SignatureScanResult result, TestChain chain, string format, string location)
    {
        Assert.Equal(3, result.Certificates.Count);

        var leaf = result.Certificates[0];
        var intermediate = result.Certificates[1];
        var root = result.Certificates[2];

        Assert.Equal("CN=Test Leaf", leaf.Subject);
        Assert.Equal("CN=Test Intermediate", leaf.Issuer);
        Assert.Equal("CN=Test Intermediate", intermediate.Subject);
        Assert.Equal("CN=Test Root", intermediate.Issuer);
        Assert.Equal("CN=Test Root", root.Subject);
        Assert.Equal("CN=Test Root", root.Issuer);

        Assert.Equal(Fingerprint(chain.Leaf), leaf.Sha256Fingerprint);
        Assert.Equal(Fingerprint(chain.Intermediate), intermediate.Sha256Fingerprint);
        Assert.Equal(Fingerprint(chain.Root), root.Sha256Fingerprint);

        Assert.All(result.Certificates, certificate =>
        {
            Assert.Equal(format, certificate.Format);
            Assert.Equal(new FindingLocation(location), certificate.Location);
            Assert.Null(certificate.Problem);
            Assert.False(certificate.HasPrivateKey);
        });
    }

    // Authenticode

    [Fact]
    public void Signed_dll_gives_one_signature_and_the_chain_leaf_first()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed));

        var result = Scan("app.dll", pe);

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("Authenticode", signature.Format);
        Assert.Equal(new FindingLocation("app.dll"), signature.Location);
        Assert.Equal(new AlgorithmUse("SHA-2", HashOutputBits: 256), signature.Digest);
        Assert.Null(signature.Problem);

        AssertChain(result, Mixed, "Authenticode", "app.dll");
        Assert.Equal(new AlgorithmUse("RSA", KeySizeBits: 2048), result.Certificates[0].PublicKey);
        Assert.Equal(new AlgorithmUse("ECDSA", Curve: "P-384"), result.Certificates[1].PublicKey);
        Assert.Equal(new AlgorithmUse("RSA", KeySizeBits: 3072), result.Certificates[2].PublicKey);
    }

    [Fact]
    public void Ecdsa_chain_reports_p256_keys_and_the_catalog_signature_algorithm()
    {
        using var chain = TestChain.Build(KeySpec.P256, KeySpec.P256, KeySpec.P256);
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(chain));

        var result = Scan("ec.dll", pe);

        Assert.Equal(3, result.Certificates.Count);
        Assert.All(result.Certificates, certificate => Assert.Equal(new AlgorithmUse("ECDSA", Curve: "P-256"), certificate.PublicKey));
        Assert.All(result.Certificates, certificate => Assert.Equal("SHA256withECDSA", certificate.Signature!.Name));
    }

    [Fact]
    public void Extra_timestamp_authority_certificate_is_not_returned()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed, includeTsa: true));

        var result = Scan("app.dll", pe);

        AssertChain(result, Mixed, "Authenticode", "app.dll");
        Assert.DoesNotContain(result.Certificates, certificate => certificate.Subject == "CN=Test TSA");
    }

    [Fact]
    public void Chain_stops_when_the_issuer_is_not_in_the_blob()
    {
        // Root is embedded but unreachable: the intermediate that links to it is missing.
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed, includeIntermediate: false));

        var result = Scan("app.dll", pe);

        var leaf = Assert.Single(result.Certificates);
        Assert.Equal("CN=Test Leaf", leaf.Subject);
    }

    [Fact]
    public void Chain_without_the_root_ends_at_the_intermediate()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed, includeRoot: false));

        var result = Scan("app.dll", pe);

        Assert.Equal(["CN=Test Leaf", "CN=Test Intermediate"], result.Certificates.Select(certificate => certificate.Subject));
    }

    [Fact]
    public void Self_signed_signer_gives_a_single_certificate()
    {
        using var signer = TestChain.SelfSigned("CN=Solo Signer", KeySpec.P256);
        var blob = SignedFixtures.TestSignature(signer, [signer]);

        var result = Scan("solo.exe", SignedFixtures.SignedPe(SignedFixtures.RealPe(), blob));

        var certificate = Assert.Single(result.Certificates);
        Assert.Equal("CN=Solo Signer", certificate.Subject);
        Assert.Equal("CN=Solo Signer", certificate.Issuer);
        Assert.Equal(new AlgorithmUse("ECDSA", Curve: "P-256"), certificate.PublicKey);
        Assert.Single(result.Signatures);
    }

    [Fact]
    public void Signer_certificate_missing_from_the_blob_gives_a_signature_and_no_certificates()
    {
        // The signer's certificate is not embedded, so SignerInfos[0].Certificate is null and the chain walk never starts.
        using var signer = TestChain.SelfSigned("CN=Absent Signer", KeySpec.P256);
        using var other = TestChain.SelfSigned("CN=Other", KeySpec.P256);
        var blob = SignedFixtures.TestSignature(signer, [other]);

        var result = Scan("absent.dll", SignedFixtures.SignedPe(SignedFixtures.RealPe(), blob));

        var signature = Assert.Single(result.Signatures);
        Assert.Null(signature.Problem);
        Assert.Equal(new AlgorithmUse("SHA-2", HashOutputBits: 256), signature.Digest);
        Assert.Empty(result.Certificates);
    }

    [Theory]
    [InlineData("2.16.840.1.101.3.4.2.1", "SHA-2", 256)]
    [InlineData("2.16.840.1.101.3.4.2.2", "SHA-2", 384)]
    [InlineData("2.16.840.1.101.3.4.2.3", "SHA-2", 512)]
    public void Digest_comes_from_the_signer_info(string oid, string algorithm, int bits)
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed, oid));

        var result = Scan("app.dll", pe);

        Assert.Equal(new AlgorithmUse(algorithm, HashOutputBits: bits), Assert.Single(result.Signatures).Digest);
    }

    [Fact]
    public void Sha1_digest_oid_is_mapped_for_weak_signatures()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed, "1.3.14.3.2.26"));

        var result = Scan("app.dll", pe);

        Assert.Equal(new AlgorithmUse("SHA-1", HashOutputBits: 160), Assert.Single(result.Signatures).Digest);
    }

    [Fact]
    public void Two_blobs_give_two_signatures_in_order_each_followed_by_its_chain()
    {
        using var second = TestChain.Build(KeySpec.P256, KeySpec.P256, KeySpec.P256);
        var pe = SignedFixtures.SignedPe(
            SignedFixtures.RealPe(),
            SignedFixtures.TestSignature(Mixed),
            SignedFixtures.TestSignature(second, Sha384Oid));

        var result = Scan("two.dll", pe);

        Assert.Equal(2, result.Signatures.Count);
        Assert.Equal(new AlgorithmUse("SHA-2", HashOutputBits: 256), result.Signatures[0].Digest);
        Assert.Equal(new AlgorithmUse("SHA-2", HashOutputBits: 384), result.Signatures[1].Digest);
        Assert.Equal(6, result.Certificates.Count);
        Assert.Equal(Fingerprint(Mixed.Leaf), result.Certificates[0].Sha256Fingerprint);
        Assert.Equal(Fingerprint(second.Leaf), result.Certificates[3].Sha256Fingerprint);
    }

    [Fact]
    public void Signer_info_less_blob_gives_a_signature_with_no_digest_and_no_problem()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.SignedDataWithoutSigner());

        var result = Scan("nosigner.dll", pe);

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("Authenticode", signature.Format);
        Assert.Null(signature.Digest);
        Assert.Null(signature.Problem);
        Assert.Empty(result.Certificates);
    }

    [Fact]
    public void Blob_that_is_not_cms_gives_one_unreadable_signature_and_no_certificates()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), Enumerable.Range(0, 64).Select(i => (byte)i).ToArray());

        var result = Scan("garbage.dll", pe);

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("Authenticode", signature.Format);
        Assert.Equal(new FindingLocation("garbage.dll"), signature.Location);
        Assert.Equal("unreadable", signature.Problem);
        Assert.Null(signature.Digest);
        Assert.Empty(result.Certificates);
    }

    // SignedCms.Decode keeps embedded certificates as raw bytes; they are parsed only when read.
    [Fact]
    public void Embedded_certificate_that_does_not_parse_gives_one_unreadable_signature()
    {
        var blob = SignedFixtures.TestSignature(Mixed);
        var root = Mixed.Root.RawData;
        var at = blob.AsSpan().IndexOf(root);
        Assert.True(at >= 0);
        // The root's tbsCertificate tag turns from SEQUENCE into SET: CMS still decodes, X.509 does not.
        Assert.Equal(0x30, blob[at + 4]);
        blob[at + 4] = 0x31;

        var result = Scan("badcert.dll", SignedFixtures.SignedPe(SignedFixtures.RealPe(), blob));

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("unreadable", signature.Problem);
        Assert.Empty(result.Certificates);
    }

    [Fact]
    public void Never_throws_on_a_mutated_signature()
    {
        var blob = SignedFixtures.TestSignature(Mixed);
        var random = new Random(9);
        for (var i = 0; i < 400; i++)
        {
            var mutated = (byte[])blob.Clone();
            for (var flips = random.Next(1, 4); flips > 0; flips--)
            {
                mutated[random.Next(mutated.Length)] = (byte)random.Next(256);
            }

            var result = Scan("fuzz.dll", SignedFixtures.SignedPe(SignedFixtures.RealPe(), mutated));

            Assert.Single(result.Signatures);
        }
    }

    // A sparse file costs no disk on Unix; Windows would write every byte. Above 2 GiB a whole-file read fails.
    [Fact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public void Dll_larger_than_2_gib_gives_its_chain()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Sparse files");
        const long offset = 3L << 30;
        var table = SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, SignedFixtures.TestSignature(Mixed));
        var path = temp.File("large.dll");
        using (var file = File.Create(path))
        {
            file.Write(SignedFixtures.WithDirectory(SignedFixtures.RealPe(), (uint)offset, (uint)table.Length));
            file.Position = offset;
            file.Write(table);
        }

        var result = SignatureFileScanner.Scan(path, new FindingLocation("large.dll"));

        Assert.Null(Assert.Single(result.Signatures).Problem);
        AssertChain(result, Mixed, "Authenticode", "large.dll");
    }

    [Fact]
    public void Good_blob_next_to_a_bad_one_still_yields_its_chain()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), [0xDE, 0xAD], SignedFixtures.TestSignature(Mixed));

        var result = Scan("mixed.dll", pe);

        Assert.Equal(2, result.Signatures.Count);
        Assert.Equal("unreadable", result.Signatures[0].Problem);
        Assert.Null(result.Signatures[1].Problem);
        Assert.Equal(3, result.Certificates.Count);
    }

    [Fact]
    public void Malformed_certificate_table_gives_one_unreadable_signature()
    {
        var table = SignedFixtures.RawEntry(0x1000, SignedFixtures.Pkcs7SignedData, [1, 2, 3]);
        var pe = SignedFixtures.PeWithCertificateTable(SignedFixtures.RealPe(), table);

        var result = Scan("bad.dll", pe);

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("Authenticode", signature.Format);
        Assert.Equal("unreadable", signature.Problem);
        Assert.Equal(new FindingLocation("bad.dll"), signature.Location);
        Assert.Empty(result.Certificates);
    }

    [Fact]
    public void Directory_pointing_past_the_end_gives_one_unreadable_signature()
    {
        var pe = SignedFixtures.WithDirectory(SignedFixtures.RealPe(), 0xFFFFFFF0, 0x20);

        var result = Scan("overflow.exe", pe);

        Assert.Equal("unreadable", Assert.Single(result.Signatures).Problem);
        Assert.Empty(result.Certificates);
    }

    [Fact]
    public void Unsigned_dll_gives_an_empty_result()
    {
        AssertEmpty(Scan("plain.dll", SignedFixtures.RealPe()));
    }

    [Fact]
    public void File_that_is_not_a_pe_gives_an_empty_result()
    {
        AssertEmpty(Scan("fake.dll", "not a pe"u8.ToArray()));
    }

    [Fact]
    public void Empty_dll_gives_an_empty_result()
    {
        AssertEmpty(Scan("empty.dll", []));
    }

    [Theory]
    [InlineData("app.DLL")]
    [InlineData("app.Dll")]
    [InlineData("app.EXE")]
    [InlineData("app.exe")]
    public void Extension_match_is_case_insensitive_for_pe_files(string name)
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed));

        var result = Scan(name, pe);

        Assert.Equal("Authenticode", Assert.Single(result.Signatures).Format);
        Assert.Equal(3, result.Certificates.Count);
    }

    [Fact]
    public void Location_is_exactly_the_one_passed_in()
    {
        var pe = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed));
        var path = temp.File("sub/dir/app.dll");
        File.WriteAllBytes(path, pe);
        var location = new FindingLocation("sub/dir/app.dll", 3, 4);

        var result = SignatureFileScanner.Scan(path, location);

        Assert.Equal(location, Assert.Single(result.Signatures).Location);
        Assert.All(result.Certificates, certificate => Assert.Equal(location, certificate.Location));
    }

    // NuGet packages

    [Fact]
    public void Signed_nupkg_gives_a_package_signature_and_the_chain()
    {
        var nupkg = SignedFixtures.SignedNupkg(SignedFixtures.TestSignature(Mixed, includeTsa: true));

        var result = Scan("pkg.1.0.0.nupkg", nupkg);

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("NuGet package signature", signature.Format);
        Assert.Equal(new FindingLocation("pkg.1.0.0.nupkg"), signature.Location);
        Assert.Equal(new AlgorithmUse("SHA-2", HashOutputBits: 256), signature.Digest);
        AssertChain(result, Mixed, "NuGet package signature", "pkg.1.0.0.nupkg");
    }

    [Fact]
    public void Nupkg_extension_match_is_case_insensitive()
    {
        var result = Scan("pkg.NUPKG", SignedFixtures.SignedNupkg(SignedFixtures.TestSignature(Mixed)));

        Assert.Equal("NuGet package signature", Assert.Single(result.Signatures).Format);
    }

    [Fact]
    public void Unsigned_nupkg_gives_an_empty_result()
    {
        AssertEmpty(Scan("pkg.nupkg", SignedFixtures.SignedNupkg(signature: null)));
    }

    [Fact]
    public void Nupkg_with_a_corrupt_signature_gives_one_unreadable_signature()
    {
        var result = Scan("pkg.nupkg", SignedFixtures.SignedNupkg([1, 2, 3, 4]));

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("NuGet package signature", signature.Format);
        Assert.Equal("unreadable", signature.Problem);
        Assert.Empty(result.Certificates);
    }

    [Fact]
    public void Nupkg_that_is_not_a_zip_gives_one_unreadable_signature()
    {
        var result = Scan("pkg.nupkg", "plain text"u8.ToArray());

        var signature = Assert.Single(result.Signatures);
        Assert.Equal("NuGet package signature", signature.Format);
        Assert.Equal("unreadable", signature.Problem);
        Assert.Empty(result.Certificates);
    }

    [Fact]
    public void Scanning_a_nupkg_releases_the_file()
    {
        var path = temp.File("pkg.nupkg");
        File.WriteAllBytes(path, SignedFixtures.SignedNupkg(SignedFixtures.TestSignature(Mixed)));

        _ = SignatureFileScanner.Scan(path, new FindingLocation("pkg.nupkg"));

        // Fails with an IOException on Windows, and leaves a handle on Unix that Dispose of the temp directory would not notice; opening for write is the portable check.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        Assert.True(stream.CanWrite);
    }

    // Other files

    [Theory]
    [InlineData("notes.txt")]
    [InlineData("app.pdb")]
    [InlineData("pkg.snupkg")]
    [InlineData("app.dll.txt")]
    [InlineData("noextension")]
    public void Other_files_give_an_empty_result_even_when_their_bytes_look_signed(string name)
    {
        var signedBytes = SignedFixtures.SignedPe(SignedFixtures.RealPe(), SignedFixtures.TestSignature(Mixed));

        AssertEmpty(Scan(name, signedBytes));
    }

    [Theory]
    [InlineData("a.dll", true)]
    [InlineData("a.exe", true)]
    [InlineData("a.nupkg", true)]
    [InlineData("a.DLL", true)]
    [InlineData("a.Exe", true)]
    [InlineData("a.NuPkg", true)]
    [InlineData("dir/sub/a.dll", true)]
    [InlineData("/abs/path/a.NUPKG", true)]
    [InlineData("a.snupkg", false)]
    [InlineData("a.SNUPKG", false)]
    [InlineData("a.pdb", false)]
    [InlineData("a.txt", false)]
    [InlineData("a.dll.txt", false)]
    [InlineData("a.dll.bak", false)]
    [InlineData("dll", false)]
    [InlineData("a.dl", false)]
    [InlineData("a.dlls", false)]
    [InlineData("", false)]
    public void IsSignable_follows_the_extension(string path, bool expected)
    {
        Assert.Equal(expected, SignatureFileScanner.IsSignable(path));
    }

    [Fact]
    public void Format_constants_are_the_published_text()
    {
        Assert.Equal("Authenticode", SignatureFileScanner.Authenticode);
        Assert.Equal("NuGet package signature", SignatureFileScanner.PackageSignature);
    }
}

public sealed class AlgorithmOidsDigestTests
{
    [Theory]
    [InlineData("2.16.840.1.101.3.4.2.1", "SHA-2", 256)]
    [InlineData("2.16.840.1.101.3.4.2.2", "SHA-2", 384)]
    [InlineData("2.16.840.1.101.3.4.2.3", "SHA-2", 512)]
    [InlineData("2.16.840.1.101.3.4.2.8", "SHA-3", 256)]
    [InlineData("2.16.840.1.101.3.4.2.9", "SHA-3", 384)]
    [InlineData("2.16.840.1.101.3.4.2.10", "SHA-3", 512)]
    [InlineData("1.3.14.3.2.26", "SHA-1", 160)]
    [InlineData("1.2.840.113549.2.5", "MD5", 128)]
    public void Known_digest_oids_map_to_algorithm_and_output_bits(string oid, string algorithm, int bits)
    {
        Assert.Equal(new AlgorithmUse(algorithm, HashOutputBits: bits), AlgorithmOids.Digest(oid));
    }

    [Fact]
    public void Null_oid_gives_null()
    {
        Assert.Null(AlgorithmOids.Digest(null));
    }

    [Theory]
    [InlineData("1.2.3.4")]
    [InlineData("")]
    [InlineData("sha256")]
    [InlineData("2.16.840.1.101.3.4.2.4")]
    [InlineData("2.16.840.1.101.3.4.2.11")]
    [InlineData("2.16.840.1.101.3.4.2.1.0")]
    [InlineData("1.2.840.113549.1.1.11")]
    public void Unknown_oid_gives_null(string oid)
    {
        Assert.Null(AlgorithmOids.Digest(oid));
    }
}
