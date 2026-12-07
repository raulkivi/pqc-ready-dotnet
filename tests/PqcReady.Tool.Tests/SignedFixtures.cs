using System.Buffers.Binary;
using System.Formats.Asn1;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace PqcReady.Tool.Tests;

/// <summary>Key to generate for one certificate of a <see cref="TestChain"/>.</summary>
internal sealed record KeySpec(int? RsaBits, ECCurve? Curve)
{
    public static readonly KeySpec P256 = Ecdsa(ECCurve.NamedCurves.nistP256);

    public static readonly KeySpec P384 = Ecdsa(ECCurve.NamedCurves.nistP384);

    public static KeySpec Rsa(int bits) => new(bits, null);

    public static KeySpec Ecdsa(ECCurve curve) => new(null, curve);

    public static X509Certificate2 Attach(X509Certificate2 publicOnly, IDisposable key)
    {
        try
        {
            return key switch
            {
                RSA rsa => publicOnly.CopyWithPrivateKey(rsa),
                ECDsa ecdsa => publicOnly.CopyWithPrivateKey(ecdsa),
                _ => throw new InvalidOperationException(),
            };
        }
        finally
        {
            // CopyWithPrivateKey duplicates the key, so the original can go.
            key.Dispose();
        }
    }

    public (CertificateRequest Request, IDisposable Key) NewRequest(string subject)
    {
        if (RsaBits is { } bits)
        {
            var rsa = RSA.Create(bits);
            return (new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), rsa);
        }

        var ecdsa = ECDsa.Create(Curve!.Value);
        return (new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256), ecdsa);
    }
}

/// <summary>Root (self-signed) to intermediate to leaf. Every certificate carries its private key so each can issue or sign.</summary>
internal sealed class TestChain : IDisposable
{
    private static readonly DateTimeOffset NotBefore = DateTimeOffset.UtcNow.AddDays(-1);
    private static readonly DateTimeOffset NotAfter = DateTimeOffset.UtcNow.AddDays(30);

    private TestChain(X509Certificate2 root, X509Certificate2 intermediate, X509Certificate2 leaf)
    {
        Root = root;
        Intermediate = intermediate;
        Leaf = leaf;
    }

    public X509Certificate2 Root { get; }

    public X509Certificate2 Intermediate { get; }

    public X509Certificate2 Leaf { get; }

    public static TestChain Build(KeySpec root, KeySpec intermediate, KeySpec leaf)
    {
        var rootCertificate = SelfSigned("CN=Test Root", root, certificateAuthority: true);
        var intermediateCertificate = Issue(rootCertificate, "CN=Test Intermediate", intermediate, certificateAuthority: true);
        var leafCertificate = Issue(intermediateCertificate, "CN=Test Leaf", leaf, certificateAuthority: false);
        return new TestChain(rootCertificate, intermediateCertificate, leafCertificate);
    }

    public static X509Certificate2 SelfSigned(string subject, KeySpec spec, bool certificateAuthority = false)
    {
        var (request, key) = spec.NewRequest(subject);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority, false, 0, true));
        // CreateSelfSigned already returns the certificate with its key attached; the key object stays alive with it.
        _ = key;
        return request.CreateSelfSigned(NotBefore, NotAfter);
    }

    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        Leaf.Dispose();
    }

    private static X509Certificate2 Issue(X509Certificate2 issuer, string subject, KeySpec spec, bool certificateAuthority)
    {
        var (request, key) = spec.NewRequest(subject);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority, false, 0, true));
        var serial = RandomNumberGenerator.GetBytes(8);
        serial[0] = (byte)((serial[0] & 0x7F) | 0x01);
        // The generator overload lets an RSA issuer sign an EC subject and the reverse; the plain overload insists on matching key types.
        using var issuerRsa = issuer.GetRSAPrivateKey();
        using var issuerEcdsa = issuerRsa is null ? issuer.GetECDsaPrivateKey() : null;
        var generator = issuerRsa is not null
            ? X509SignatureGenerator.CreateForRSA(issuerRsa, RSASignaturePadding.Pkcs1)
            : X509SignatureGenerator.CreateForECDsa(issuerEcdsa!);
        using var publicOnly = request.Create(issuer.SubjectName, generator, NotBefore, NotAfter, serial);
        return KeySpec.Attach(publicOnly, key);
    }
}

/// <summary>Builds signed PE files, PKCS#7 blobs and packages. Layout offsets follow the published PE/COFF format, not the code under test.</summary>
internal static class SignedFixtures
{
    public const string SpcIndirectDataContent = "1.3.6.1.4.1.311.2.1.4";
    public const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    public const ushort Pkcs7SignedData = 2;

    /// <summary>A real, unsigned managed PE (PE32 or PE32+, whichever the test assembly is).</summary>
    public static byte[] RealPe() => File.ReadAllBytes(typeof(SignedFixtures).Assembly.Location);

    /// <summary>A minimal PE with 16 data directories, all zero. Lets tests cover both magics and truncate at exact offsets.</summary>
    public static byte[] SyntheticPe(bool pe32Plus, uint numberOfRvaAndSizes = 16)
    {
        const int peOffset = 0x80;
        var optionalSize = pe32Plus ? 0xF0 : 0xE0;
        var pe = new byte[peOffset + 24 + optionalSize];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C), peOffset);
        pe[peOffset] = (byte)'P';
        pe[peOffset + 1] = (byte)'E';
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(peOffset + 20), (ushort)optionalSize);
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(peOffset + 24), pe32Plus ? (ushort)0x20B : (ushort)0x10B);
        var layout = PeLayout.Of(pe);
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(layout.CountOffset), numberOfRvaAndSizes);
        return pe;
    }

    /// <summary>One WIN_CERTIFICATE entry: dwLength = 8 + payload, then zero padding to 8 bytes.</summary>
    public static byte[] CertificateEntry(ushort type, byte[] payload, ushort revision = 0x0200) =>
        RawEntry((uint)(8 + payload.Length), type, payload, revision);

    /// <summary>Like <see cref="CertificateEntry"/> but with dwLength written as given, for malformed tables.</summary>
    public static byte[] RawEntry(uint dwLength, ushort type, byte[] payload, ushort revision = 0x0200)
    {
        var size = (8 + payload.Length + 7) & ~7;
        var entry = new byte[size];
        BinaryPrimitives.WriteUInt32LittleEndian(entry.AsSpan(0), dwLength);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(4), revision);
        BinaryPrimitives.WriteUInt16LittleEndian(entry.AsSpan(6), type);
        payload.CopyTo(entry, 8);
        return entry;
    }

    public static byte[] Concat(params byte[][] parts) => parts.SelectMany(part => part).ToArray();

    /// <summary>Appends <paramref name="table"/> at an 8-byte aligned offset and points data directory 4 at it. Returns the new file.</summary>
    public static byte[] PeWithCertificateTable(byte[] pe, byte[] table) =>
        PeWithCertificateTable(pe, table, (uint)table.Length);

    /// <summary>As above but the directory records <paramref name="declaredSize"/>, which may differ from the table length.</summary>
    public static byte[] PeWithCertificateTable(byte[] pe, byte[] table, uint declaredSize)
    {
        var offset = (pe.Length + 7) & ~7;
        var file = new byte[offset + table.Length];
        pe.CopyTo(file, 0);
        table.CopyTo(file, offset);
        return WithDirectory(file, (uint)offset, declaredSize);
    }

    /// <summary>Appends one type-2 entry per blob.</summary>
    public static byte[] SignedPe(byte[] pe, params byte[][] pkcs7Blobs) =>
        PeWithCertificateTable(pe, Concat(pkcs7Blobs.Select(blob => CertificateEntry(Pkcs7SignedData, blob)).ToArray()));

    /// <summary>Writes the raw security directory fields (file offset, size), nothing else.</summary>
    public static byte[] WithDirectory(byte[] pe, uint offset, uint size)
    {
        var copy = (byte[])pe.Clone();
        var layout = PeLayout.Of(copy);
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(layout.DirectoryOffset), offset);
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(layout.DirectoryOffset + 4), size);
        return copy;
    }

    public static byte[] WithNumberOfRvaAndSizes(byte[] pe, uint count)
    {
        var copy = (byte[])pe.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(PeLayout.Of(copy).CountOffset), count);
        return copy;
    }

    public static byte[] WithMagic(byte[] pe, ushort magic)
    {
        var copy = (byte[])pe.Clone();
        BinaryPrimitives.WriteUInt16LittleEndian(copy.AsSpan(PeLayout.Of(copy).OptionalHeader), magic);
        return copy;
    }

    public static byte[] WithPeOffset(byte[] pe, int peOffset)
    {
        var copy = (byte[])pe.Clone();
        BinaryPrimitives.WriteInt32LittleEndian(copy.AsSpan(0x3C), peOffset);
        return copy;
    }

    /// <summary>An Authenticode-style SignedCms signed by <paramref name="signer"/>; only <paramref name="embedded"/> ends up in the certificate set.</summary>
    public static byte[] TestSignature(X509Certificate2 signer, IEnumerable<X509Certificate2> embedded, string digestOid = Sha256Oid)
    {
        var content = new ContentInfo(new Oid(SpcIndirectDataContent), [1, 2, 3, 4, 5]);
        var cms = new SignedCms(content);
        // IncludeOption.None plus explicit Certificates keeps the set exactly what the test lists, whatever the platform chain builder finds.
        var cmsSigner = new CmsSigner(signer)
        {
            DigestAlgorithm = new Oid(digestOid),
            IncludeOption = X509IncludeOption.None,
        };
        foreach (var certificate in embedded)
        {
            cmsSigner.Certificates.Add(certificate);
        }

        cms.ComputeSignature(cmsSigner, silent: true);
        return cms.Encode();
    }

    /// <summary>Signed by the leaf; embeds leaf, intermediate, root (each optional except the leaf) and optionally an unrelated "TSA" certificate.</summary>
    public static byte[] TestSignature(
        TestChain chain,
        string digestOid = Sha256Oid,
        bool includeTsa = false,
        bool includeIntermediate = true,
        bool includeRoot = true)
    {
        var embedded = new List<X509Certificate2> { chain.Leaf };
        if (includeIntermediate)
        {
            embedded.Add(chain.Intermediate);
        }

        if (includeRoot)
        {
            embedded.Add(chain.Root);
        }

        using var tsa = includeTsa ? TestChain.SelfSigned("CN=Test TSA", KeySpec.P256) : null;
        if (tsa is not null)
        {
            embedded.Add(tsa);
        }

        return TestSignature(chain.Leaf, embedded, digestOid);
    }

    /// <summary>A SignedData with empty digestAlgorithms and signerInfos, so SignedCms.Decode succeeds with no signer.</summary>
    public static byte[] SignedDataWithoutSigner()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.2.840.113549.1.7.2");
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                using (writer.PushSetOf())
                {
                }

                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(SpcIndirectDataContent);
                }

                using (writer.PushSetOf())
                {
                }
            }
        }

        return writer.Encode();
    }

    /// <summary>A zip with an empty package.nuspec and, when <paramref name="signature"/> is given, an entry of that name.</summary>
    public static byte[] SignedNupkg(byte[]? signature, string signatureEntryName = ".signature.p7s")
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var nuspec = zip.CreateEntry("package.nuspec").Open())
            {
                nuspec.Write("<package/>"u8);
            }

            if (signature is not null)
            {
                using var entry = zip.CreateEntry(signatureEntryName).Open();
                entry.Write(signature);
            }
        }

        return stream.ToArray();
    }

    /// <summary>The optional-header offsets the API document derives from the magic.</summary>
    internal readonly record struct PeLayout(int PeOffset, int OptionalHeader, ushort Magic, int CountOffset, int DirectoryOffset)
    {
        public static PeLayout Of(byte[] pe)
        {
            var peOffset = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3C));
            var opt = peOffset + 24;
            var magic = BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(opt));
            return magic switch
            {
                0x10B => new PeLayout(peOffset, opt, magic, opt + 92, opt + 128),
                0x20B => new PeLayout(peOffset, opt, magic, opt + 108, opt + 144),
                _ => throw new InvalidOperationException($"Unexpected magic 0x{magic:X}."),
            };
        }
    }
}
