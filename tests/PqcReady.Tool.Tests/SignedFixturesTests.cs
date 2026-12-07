using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography.Pkcs;

namespace PqcReady.Tool.Tests;

/// <summary>Guards the helpers the hidden tests rely on, so a fixture bug is not mistaken for an implementation bug.</summary>
public sealed class SignedFixturesTests
{
    [Fact]
    public void Test_signature_decodes_and_carries_exactly_the_listed_certificates()
    {
        using var chain = TestChain.Build(KeySpec.Rsa(2048), KeySpec.P384, KeySpec.P256);

        var cms = new SignedCms();
        cms.Decode(SignedFixtures.TestSignature(chain, includeTsa: true));

        Assert.Equal(4, cms.Certificates.Count);
        Assert.Equal("1.3.6.1.4.1.311.2.1.4", cms.ContentInfo.ContentType.Value);
        Assert.Single(cms.SignerInfos.Cast<SignerInfo>());
        var signer = cms.SignerInfos[0];
        Assert.Equal(SignedFixtures.Sha256Oid, signer.DigestAlgorithm.Value);
        Assert.Equal(chain.Leaf.Thumbprint, signer.Certificate!.Thumbprint);
    }

    [Fact]
    public void Test_signature_without_tsa_or_optional_certificates_shrinks_the_set()
    {
        using var chain = TestChain.Build(KeySpec.P256, KeySpec.P256, KeySpec.P256);

        var all = new SignedCms();
        all.Decode(SignedFixtures.TestSignature(chain));
        var leafOnly = new SignedCms();
        leafOnly.Decode(SignedFixtures.TestSignature(chain, includeIntermediate: false, includeRoot: false));

        Assert.Equal(3, all.Certificates.Count);
        Assert.Single(leafOnly.Certificates);
    }

    [Fact]
    public void Test_signature_honors_the_digest_oid()
    {
        using var chain = TestChain.Build(KeySpec.P256, KeySpec.P256, KeySpec.P256);
        var cms = new SignedCms();

        cms.Decode(SignedFixtures.TestSignature(chain, "2.16.840.1.101.3.4.2.2"));

        Assert.Equal("2.16.840.1.101.3.4.2.2", cms.SignerInfos[0].DigestAlgorithm.Value);
    }

    [Fact]
    public void Chain_issuers_match_subjects()
    {
        using var chain = TestChain.Build(KeySpec.Rsa(2048), KeySpec.P384, KeySpec.P256);

        Assert.Equal(chain.Root.SubjectName.RawData, chain.Root.IssuerName.RawData);
        Assert.Equal(chain.Root.SubjectName.RawData, chain.Intermediate.IssuerName.RawData);
        Assert.Equal(chain.Intermediate.SubjectName.RawData, chain.Leaf.IssuerName.RawData);
        Assert.True(chain.Leaf.HasPrivateKey);
    }

    [Fact]
    public void Real_pe_has_a_known_magic_and_no_certificate_table()
    {
        var pe = SignedFixtures.RealPe();
        var layout = SignedFixtures.PeLayout.Of(pe);

        Assert.Contains(layout.Magic, new ushort[] { 0x10B, 0x20B });
        Assert.True(BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(layout.CountOffset)) >= 5);
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(layout.DirectoryOffset)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Signed_pe_has_the_entry_at_the_directory_offset(bool synthetic)
    {
        var blob = new byte[] { 1, 2, 3, 4, 5 };
        var pe = synthetic ? SignedFixtures.SyntheticPe(pe32Plus: true) : SignedFixtures.RealPe();

        var signed = SignedFixtures.SignedPe(pe, blob);

        var layout = SignedFixtures.PeLayout.Of(signed);
        var offset = (int)BinaryPrimitives.ReadUInt32LittleEndian(signed.AsSpan(layout.DirectoryOffset));
        var size = (int)BinaryPrimitives.ReadUInt32LittleEndian(signed.AsSpan(layout.DirectoryOffset + 4));
        Assert.Equal(0, offset % 8);
        Assert.Equal(signed.Length, offset + size);
        Assert.Equal(16, size);
        Assert.Equal(13u, BinaryPrimitives.ReadUInt32LittleEndian(signed.AsSpan(offset)));
        Assert.Equal(0x0200, BinaryPrimitives.ReadUInt16LittleEndian(signed.AsSpan(offset + 4)));
        Assert.Equal(2, BinaryPrimitives.ReadUInt16LittleEndian(signed.AsSpan(offset + 6)));
        Assert.Equal(blob, signed.AsSpan(offset + 8, 5).ToArray());
        Assert.Equal(new byte[] { 0, 0, 0 }, signed.AsSpan(offset + 13, 3).ToArray());
    }

    [Fact]
    public void Synthetic_pe_layouts_follow_the_magic()
    {
        var pe32 = SignedFixtures.PeLayout.Of(SignedFixtures.SyntheticPe(pe32Plus: false));
        var pe32Plus = SignedFixtures.PeLayout.Of(SignedFixtures.SyntheticPe(pe32Plus: true));

        Assert.Equal((0x10B, 0x80 + 24 + 92, 0x80 + 24 + 128), (pe32.Magic, pe32.CountOffset, pe32.DirectoryOffset));
        Assert.Equal((0x20B, 0x80 + 24 + 108, 0x80 + 24 + 144), (pe32Plus.Magic, pe32Plus.CountOffset, pe32Plus.DirectoryOffset));
    }

    [Fact]
    public void Malformed_variants_change_only_their_field()
    {
        var pe = SignedFixtures.SyntheticPe(pe32Plus: false);

        Assert.Equal(4u, BinaryPrimitives.ReadUInt32LittleEndian(SignedFixtures.WithNumberOfRvaAndSizes(pe, 4).AsSpan(SignedFixtures.PeLayout.Of(pe).CountOffset)));
        Assert.Equal(0x107, BinaryPrimitives.ReadUInt16LittleEndian(SignedFixtures.WithMagic(pe, 0x107).AsSpan(SignedFixtures.PeLayout.Of(pe).OptionalHeader)));
        Assert.Equal(unchecked((int)0x80000000), BinaryPrimitives.ReadInt32LittleEndian(SignedFixtures.WithPeOffset(pe, unchecked((int)0x80000000)).AsSpan(0x3C)));
        Assert.Equal(0x10B, BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(SignedFixtures.PeLayout.Of(pe).OptionalHeader)));
    }

    [Fact]
    public void Raw_entry_writes_the_given_length_and_pads_to_8()
    {
        var entry = SignedFixtures.RawEntry(7, 1, [9, 9, 9]);

        Assert.Equal(16, entry.Length);
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32LittleEndian(entry));
        Assert.Equal(1, BinaryPrimitives.ReadUInt16LittleEndian(entry.AsSpan(6)));
    }

    [Fact]
    public void Signer_less_signed_data_decodes()
    {
        var cms = new SignedCms();

        cms.Decode(SignedFixtures.SignedDataWithoutSigner());

        Assert.Empty(cms.SignerInfos);
    }

    [Fact]
    public void Nupkg_helper_writes_nuspec_and_the_named_signature_entry()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg([7, 8, 9], "sub/.signature.p7s"));
        using var zip = new ZipArchive(stream);

        Assert.Equal(["package.nuspec", "sub/.signature.p7s"], zip.Entries.Select(entry => entry.FullName).Order());

        using var unsigned = new MemoryStream(SignedFixtures.SignedNupkg(signature: null));
        using var unsignedZip = new ZipArchive(unsigned);
        Assert.Equal("package.nuspec", Assert.Single(unsignedZip.Entries).FullName);
    }
}
