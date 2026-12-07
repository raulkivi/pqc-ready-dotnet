using System.Buffers.Binary;
using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

/// <summary>Walks the published contract of SignatureBlobReader step by step. Inputs are built byte by byte, never with the code under test.</summary>
public sealed class SignatureBlobReaderTests
{
    private static byte[] Pattern(int length, byte seed = 1) =>
        Enumerable.Range(0, length).Select(i => (byte)(seed + (i * 7))).ToArray();

    private static void AssertNone(SignatureBlobs result)
    {
        Assert.Empty(result.Blobs);
        Assert.Null(result.Problem);
    }

    private static void AssertUnreadable(SignatureBlobs result)
    {
        Assert.Equal("unreadable", result.Problem);
        Assert.Empty(result.Blobs);
    }

    private static SignatureBlobs ReadTable(bool pe32Plus, byte[] table, uint? declaredSize = null) =>
        SignatureBlobReader.FromPortableExecutable(
            SignedFixtures.PeWithCertificateTable(SignedFixtures.SyntheticPe(pe32Plus), table, declaredSize ?? (uint)table.Length));

    [Fact]
    public void Unreadable_constant_is_the_published_text()
    {
        Assert.Equal("unreadable", SignatureBlobReader.Unreadable);
    }

    [Fact]
    public void None_has_no_blobs_and_no_problem()
    {
        AssertNone(SignatureBlobs.None);
    }

    // Step 1

    [Fact]
    public void Empty_file_is_not_a_pe()
    {
        AssertNone(SignatureBlobReader.FromPortableExecutable([]));
    }

    [Fact]
    public void Shorter_than_0x40_bytes_is_not_a_pe()
    {
        var file = new byte[0x3F];
        file[0] = (byte)'M';
        file[1] = (byte)'Z';

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    [Theory]
    [InlineData((byte)'X', (byte)'Z')]
    [InlineData((byte)'M', (byte)'X')]
    [InlineData((byte)'Z', (byte)'M')]
    [InlineData((byte)0, (byte)0)]
    public void File_without_mz_signature_is_not_a_pe(byte first, byte second)
    {
        var file = SignedFixtures.SyntheticPe(pe32Plus: true);
        file[0] = first;
        file[1] = second;

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    // Step 2

    [Theory]
    [InlineData(unchecked((int)0x80000000))]
    [InlineData(-1)]
    public void Negative_pe_offset_is_not_a_pe(int peOffset)
    {
        var file = SignedFixtures.WithPeOffset(SignedFixtures.SyntheticPe(pe32Plus: false), peOffset);

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    [Theory]
    [InlineData(0x7FFFFFF0)]
    [InlineData(0x7FFFFFFF)]
    [InlineData(0x10000)]
    public void Pe_offset_past_the_end_is_not_a_pe(int peOffset)
    {
        var file = SignedFixtures.WithPeOffset(SignedFixtures.SyntheticPe(pe32Plus: false), peOffset);

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    [Fact]
    public void File_ending_23_bytes_after_pe_offset_is_not_a_pe()
    {
        var full = SignedFixtures.SyntheticPe(pe32Plus: true);
        var layout = SignedFixtures.PeLayout.Of(full);

        AssertNone(SignatureBlobReader.FromPortableExecutable(full[..(layout.PeOffset + 23)]));
    }

    [Fact]
    public void File_ending_exactly_24_bytes_after_pe_offset_has_no_room_for_a_magic()
    {
        var full = SignedFixtures.SyntheticPe(pe32Plus: true);
        var layout = SignedFixtures.PeLayout.Of(full);

        AssertNone(SignatureBlobReader.FromPortableExecutable(full[..(layout.PeOffset + 24)]));
    }

    [Theory]
    [InlineData((byte)'P', (byte)'X', (byte)0, (byte)0)]
    [InlineData((byte)'P', (byte)'E', (byte)1, (byte)0)]
    [InlineData((byte)'P', (byte)'E', (byte)0, (byte)1)]
    [InlineData((byte)'p', (byte)'e', (byte)0, (byte)0)]
    public void Missing_pe_signature_is_not_a_pe(byte b0, byte b1, byte b2, byte b3)
    {
        var file = SignedFixtures.SignedPe(SignedFixtures.SyntheticPe(pe32Plus: true), Pattern(16));
        var peOffset = SignedFixtures.PeLayout.Of(file).PeOffset;
        file[peOffset] = b0;
        file[peOffset + 1] = b1;
        file[peOffset + 2] = b2;
        file[peOffset + 3] = b3;

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    // Step 3

    [Fact]
    public void File_ending_one_byte_into_the_optional_header_is_not_a_pe()
    {
        var full = SignedFixtures.SyntheticPe(pe32Plus: false);
        var layout = SignedFixtures.PeLayout.Of(full);

        AssertNone(SignatureBlobReader.FromPortableExecutable(full[..(layout.OptionalHeader + 1)]));
    }

    [Theory]
    [InlineData((ushort)0x107)]
    [InlineData((ushort)0x20A)]
    [InlineData((ushort)0x10C)]
    [InlineData((ushort)0)]
    [InlineData((ushort)0xFFFF)]
    public void Unknown_optional_header_magic_is_not_a_pe(ushort magic)
    {
        var signed = SignedFixtures.SignedPe(SignedFixtures.SyntheticPe(pe32Plus: false), Pattern(16));

        AssertNone(SignatureBlobReader.FromPortableExecutable(SignedFixtures.WithMagic(signed, magic)));
    }

    // Step 4

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void File_ending_before_the_directory_count_is_not_a_pe(bool pe32Plus)
    {
        var full = SignedFixtures.SyntheticPe(pe32Plus);
        var layout = SignedFixtures.PeLayout.Of(full);

        AssertNone(SignatureBlobReader.FromPortableExecutable(full[..(layout.CountOffset + 3)]));
    }

    [Theory]
    [InlineData(false, 0u)]
    [InlineData(true, 0u)]
    [InlineData(false, 4u)]
    [InlineData(true, 4u)]
    public void Fewer_than_five_directories_means_no_security_directory(bool pe32Plus, uint count)
    {
        // A directory entry is present in the bytes, but the header says it is not part of the table.
        var signed = SignedFixtures.SignedPe(SignedFixtures.SyntheticPe(pe32Plus), Pattern(16));

        AssertNone(SignatureBlobReader.FromPortableExecutable(SignedFixtures.WithNumberOfRvaAndSizes(signed, count)));
    }

    [Theory]
    [InlineData(false, 5u)]
    [InlineData(true, 5u)]
    [InlineData(false, 0xFFFFFFFFu)]
    [InlineData(true, 0xFFFFFFFFu)]
    public void Five_or_more_directories_reach_the_security_directory(bool pe32Plus, uint count)
    {
        var blob = Pattern(16);
        var signed = SignedFixtures.SignedPe(SignedFixtures.SyntheticPe(pe32Plus), blob);

        var result = SignatureBlobReader.FromPortableExecutable(SignedFixtures.WithNumberOfRvaAndSizes(signed, count));

        Assert.Null(result.Problem);
        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    // Step 5

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void File_ending_7_bytes_into_the_security_directory_is_not_a_pe(bool pe32Plus)
    {
        var full = SignedFixtures.SyntheticPe(pe32Plus);
        var layout = SignedFixtures.PeLayout.Of(full);

        AssertNone(SignatureBlobReader.FromPortableExecutable(full[..(layout.DirectoryOffset + 7)]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void File_ending_exactly_after_the_security_directory_is_unsigned(bool pe32Plus)
    {
        var full = SignedFixtures.SyntheticPe(pe32Plus);
        var layout = SignedFixtures.PeLayout.Of(full);

        AssertNone(SignatureBlobReader.FromPortableExecutable(full[..(layout.DirectoryOffset + 8)]));
    }

    // Step 6

    [Fact]
    public void Real_unsigned_pe_has_no_signature()
    {
        AssertNone(SignatureBlobReader.FromPortableExecutable(SignedFixtures.RealPe()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Zero_offset_means_unsigned(bool pe32Plus)
    {
        var file = SignedFixtures.WithDirectory(SignedFixtures.SyntheticPe(pe32Plus), 0, 0x40);

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Zero_size_means_unsigned(bool pe32Plus)
    {
        var file = SignedFixtures.WithDirectory(SignedFixtures.SyntheticPe(pe32Plus), 0x40, 0);

        AssertNone(SignatureBlobReader.FromPortableExecutable(file));
    }

    // Step 7

    [Fact]
    public void Size_one_byte_past_the_end_is_unreadable()
    {
        var table = SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, Pattern(16));

        AssertUnreadable(ReadTable(pe32Plus: true, table, declaredSize: (uint)table.Length + 1));
    }

    [Theory]
    [InlineData(0xFFFFFFFFu)]
    [InlineData(0x80000000u)]
    public void Huge_size_is_unreadable(uint size)
    {
        var table = SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, Pattern(16));

        AssertUnreadable(ReadTable(pe32Plus: false, table, declaredSize: size));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Offset_0xFFFFFFF0_with_size_0x20_is_unreadable_not_wrapped(bool pe32Plus)
    {
        // In 32-bit arithmetic the end would wrap to 0x10 and pass the range check.
        var file = SignedFixtures.WithDirectory(SignedFixtures.SyntheticPe(pe32Plus), 0xFFFFFFF0, 0x20);

        AssertUnreadable(SignatureBlobReader.FromPortableExecutable(file));
    }

    [Fact]
    public void Offset_past_the_end_of_the_file_is_unreadable()
    {
        var pe = SignedFixtures.SyntheticPe(pe32Plus: true);

        AssertUnreadable(SignatureBlobReader.FromPortableExecutable(SignedFixtures.WithDirectory(pe, (uint)pe.Length + 5, 8)));
    }

    [Fact]
    public void Offset_equal_to_the_file_length_with_size_8_is_unreadable()
    {
        var pe = SignedFixtures.SyntheticPe(pe32Plus: true);

        AssertUnreadable(SignatureBlobReader.FromPortableExecutable(SignedFixtures.WithDirectory(pe, (uint)pe.Length, 8)));
    }

    [Fact]
    public void Table_ending_exactly_at_the_end_of_the_file_is_readable()
    {
        var blob = Pattern(24);
        var table = SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, blob);

        var result = ReadTable(pe32Plus: true, table);

        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    // Step 8 and 9

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(8)]
    [InlineData(13)]
    [InlineData(100)]
    [InlineData(4096)]
    public void One_blob_round_trips_byte_exact(int length)
    {
        var blob = Pattern(length);

        var result = SignatureBlobReader.FromPortableExecutable(SignedFixtures.SignedPe(SignedFixtures.RealPe(), blob));

        Assert.Null(result.Problem);
        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void One_blob_round_trips_in_both_pe_formats(bool pe32Plus)
    {
        var blob = Pattern(21);

        var result = ReadTable(pe32Plus, SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, blob));

        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    [Fact]
    public void Returned_blob_is_a_copy_not_a_view_of_the_input()
    {
        var blob = Pattern(16);
        var file = SignedFixtures.SignedPe(SignedFixtures.SyntheticPe(pe32Plus: true), blob);

        var result = SignatureBlobReader.FromPortableExecutable(file);
        Array.Clear(file);

        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    [Fact]
    public void Two_type_2_entries_give_two_blobs_in_file_order()
    {
        var first = Pattern(13, seed: 1);
        var second = Pattern(30, seed: 100);

        var result = SignatureBlobReader.FromPortableExecutable(SignedFixtures.SignedPe(SignedFixtures.RealPe(), first, second));

        Assert.Null(result.Problem);
        Assert.Equal(2, result.Blobs.Count);
        Assert.Equal(first, result.Blobs[0]);
        Assert.Equal(second, result.Blobs[1]);
    }

    [Fact]
    public void Entry_with_empty_payload_gives_an_empty_blob()
    {
        var result = ReadTable(pe32Plus: false, SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, []));

        Assert.Null(result.Problem);
        Assert.Empty(Assert.Single(result.Blobs));
    }

    [Theory]
    [InlineData((ushort)1)]
    [InlineData((ushort)3)]
    [InlineData((ushort)4)]
    [InlineData((ushort)0)]
    [InlineData((ushort)0xFFFF)]
    public void Entries_of_other_types_are_skipped(ushort type)
    {
        var wanted = Pattern(10, seed: 50);
        var table = SignedFixtures.Concat(
            SignedFixtures.CertificateEntry(type, Pattern(19, seed: 9)),
            SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, wanted),
            SignedFixtures.CertificateEntry(type, Pattern(3, seed: 77)));

        var result = ReadTable(pe32Plus: true, table);

        Assert.Null(result.Problem);
        Assert.Equal(wanted, Assert.Single(result.Blobs));
    }

    [Fact]
    public void Only_other_type_entries_give_none()
    {
        var result = ReadTable(pe32Plus: true, SignedFixtures.CertificateEntry(1, Pattern(16)));

        AssertNone(result);
    }

    [Fact]
    public void Revision_is_not_checked()
    {
        var blob = Pattern(16);

        var result = ReadTable(pe32Plus: true, SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, blob, revision: 0x0100));

        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    [Fact]
    public void Entries_advance_by_dwLength_rounded_up_to_8()
    {
        // 8 + 5 = 13 rounds to 16; the next entry must start there, not at 13.
        var first = Pattern(5);
        var second = Pattern(9, seed: 33);

        var result = ReadTable(
            pe32Plus: false,
            SignedFixtures.Concat(
                SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, first),
                SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, second)));

        Assert.Equal(2, result.Blobs.Count);
        Assert.Equal(first, result.Blobs[0]);
        Assert.Equal(second, result.Blobs[1]);
    }

    [Fact]
    public void Last_entry_without_trailing_padding_inside_the_declared_size_is_readable()
    {
        // dwLength == end - pos is allowed; the aligned advance then runs past the end and the walk stops.
        var blob = Pattern(5);
        var table = SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, blob);

        var result = ReadTable(pe32Plus: true, table, declaredSize: 13);

        Assert.Null(result.Problem);
        Assert.Equal(blob, Assert.Single(result.Blobs));
    }

    [Fact]
    public void Declared_size_limits_the_walk_even_when_more_bytes_follow()
    {
        var first = Pattern(8);
        var table = SignedFixtures.Concat(
            SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, first),
            SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, Pattern(8, seed: 5)));

        var result = ReadTable(pe32Plus: true, table, declaredSize: 16);

        Assert.Equal(first, Assert.Single(result.Blobs));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    [InlineData(7u)]
    public void Entry_length_below_8_is_unreadable(uint dwLength)
    {
        var table = SignedFixtures.RawEntry(dwLength, SignedFixtures.Pkcs7SignedData, Pattern(16));

        AssertUnreadable(ReadTable(pe32Plus: true, table));
    }

    [Fact]
    public void Entry_length_exactly_8_is_readable()
    {
        var result = ReadTable(pe32Plus: true, SignedFixtures.RawEntry(8, SignedFixtures.Pkcs7SignedData, []));

        Assert.Empty(Assert.Single(result.Blobs));
    }

    [Theory]
    [InlineData(0xFFFFFFFFu)]
    [InlineData(0x80000000u)]
    [InlineData(0xFFFFFFF9u)]
    public void Entry_length_far_past_the_table_end_is_unreadable(uint dwLength)
    {
        var table = SignedFixtures.RawEntry(dwLength, SignedFixtures.Pkcs7SignedData, Pattern(16));

        AssertUnreadable(ReadTable(pe32Plus: false, table));
    }

    [Fact]
    public void Entry_length_one_past_the_table_end_is_unreadable()
    {
        var table = SignedFixtures.RawEntry(8 + 16 + 1, SignedFixtures.Pkcs7SignedData, Pattern(16));

        AssertUnreadable(ReadTable(pe32Plus: true, table));
    }

    [Fact]
    public void Second_entry_reaching_past_the_table_end_discards_the_first_blob()
    {
        var table = SignedFixtures.Concat(
            SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, Pattern(16)),
            SignedFixtures.RawEntry(0x1000, SignedFixtures.Pkcs7SignedData, Pattern(16)));

        AssertUnreadable(ReadTable(pe32Plus: true, table));
    }

    [Fact]
    public void Dwlength_is_checked_against_the_table_end_not_the_file_end()
    {
        // Bytes follow the table in the file, so only the declared size can reject this entry.
        var table = SignedFixtures.RawEntry(0x100, SignedFixtures.Pkcs7SignedData, Pattern(16));
        var padded = SignedFixtures.Concat(table, new byte[0x200]);
        var file = SignedFixtures.PeWithCertificateTable(SignedFixtures.SyntheticPe(pe32Plus: true), padded, declaredSize: (uint)table.Length);

        AssertUnreadable(SignatureBlobReader.FromPortableExecutable(file));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(7)]
    public void Fewer_than_8_trailing_bytes_in_the_table_are_unreadable(int trailing)
    {
        var table = SignedFixtures.Concat(
            SignedFixtures.CertificateEntry(SignedFixtures.Pkcs7SignedData, Pattern(8)),
            new byte[trailing]);

        AssertUnreadable(ReadTable(pe32Plus: true, table));
    }

    [Fact]
    public void Table_smaller_than_one_header_is_unreadable()
    {
        AssertUnreadable(ReadTable(pe32Plus: false, new byte[4]));
    }

    [Fact]
    public void Eight_zero_bytes_in_the_table_are_unreadable_because_dwLength_is_zero()
    {
        AssertUnreadable(ReadTable(pe32Plus: false, new byte[8]));
    }

    // Robustness

    [Fact]
    public void Never_throws_on_mutated_or_truncated_input()
    {
        var random = new Random(20260101);
        var baseline = SignedFixtures.SignedPe(SignedFixtures.SyntheticPe(pe32Plus: true), Pattern(21), Pattern(40, seed: 3));

        for (var iteration = 0; iteration < 3000; iteration++)
        {
            var file = (byte[])baseline.Clone();
            for (var mutation = random.Next(1, 5); mutation > 0; mutation--)
            {
                file[random.Next(file.Length)] = (byte)random.Next(256);
            }

            if (random.Next(3) == 0)
            {
                file = file[..random.Next(file.Length)];
            }

            // Aim some mutations at the fields the reader trusts.
            if (file.Length > 0x44 && random.Next(4) == 0)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(0x3C), (uint)random.NextInt64(0, uint.MaxValue));
            }

            SignatureBlobs? result = null;
            var exception = Record.Exception(() => result = SignatureBlobReader.FromPortableExecutable(file));

            Assert.Null(exception);
            Assert.True(result!.Problem is null or "unreadable");
            if (result.Problem is not null)
            {
                Assert.Empty(result.Blobs);
            }
        }
    }

    // The certificate table sits at the end of a file of any size, so only the headers and the table are read.
    [Fact]
    public void A_stream_is_read_at_the_headers_and_the_certificate_table_only()
    {
        var blob = Pattern(100);
        var file = SignedFixtures.SignedPe(SignedFixtures.Concat(SignedFixtures.RealPe(), new byte[8 * 1024 * 1024]), blob);
        using var stream = new CountingStream(file);

        var result = SignatureBlobReader.FromPortableExecutable(stream);

        Assert.Equal(blob, Assert.Single(result.Blobs));
        Assert.True(stream.BytesRead < 4096, $"{stream.BytesRead} bytes read");
    }

    private sealed class CountingStream(byte[] content) : MemoryStream(content, writable: false)
    {
        public long BytesRead { get; private set; }

        public override int Read(byte[] buffer, int offset, int count) => Count(base.Read(buffer, offset, count));

        public override int Read(Span<byte> buffer) => Count(base.Read(buffer));

        private int Count(int read)
        {
            BytesRead += read;
            return read;
        }
    }

    // FromPackage

    [Fact]
    public void Non_zip_stream_is_unreadable()
    {
        using var stream = new MemoryStream(Pattern(300));

        AssertUnreadable(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Text_stream_is_unreadable()
    {
        using var stream = new MemoryStream("this is not a zip file"u8.ToArray());

        AssertUnreadable(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Truncated_zip_is_unreadable()
    {
        var zip = SignedFixtures.SignedNupkg(Pattern(2000));
        using var stream = new MemoryStream(zip[..(zip.Length / 2)]);

        AssertUnreadable(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Zip_without_signature_entry_gives_none()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(signature: null));

        AssertNone(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Zip_with_signature_entry_returns_its_exact_bytes()
    {
        var p7s = Pattern(5000, seed: 17);
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(p7s));

        var result = SignatureBlobReader.FromPackage(stream);

        Assert.Null(result.Problem);
        Assert.Equal(p7s, Assert.Single(result.Blobs));
    }

    [Fact]
    public void Empty_signature_entry_gives_one_empty_blob()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg([]));

        var result = SignatureBlobReader.FromPackage(stream);

        Assert.Null(result.Problem);
        Assert.Empty(Assert.Single(result.Blobs));
    }

    [Fact]
    public void Entry_in_a_subfolder_is_not_the_package_signature()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(Pattern(64), "sub/.signature.p7s"));

        AssertNone(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Root_entry_wins_over_a_subfolder_entry()
    {
        var root = Pattern(64, seed: 2);
        using var buffer = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(buffer, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var nested = zip.CreateEntry("sub/.signature.p7s").Open())
            {
                nested.Write(Pattern(10, seed: 99));
            }

            using (var top = zip.CreateEntry(".signature.p7s").Open())
            {
                top.Write(root);
            }
        }

        buffer.Position = 0;
        var result = SignatureBlobReader.FromPackage(buffer);

        Assert.Equal(root, Assert.Single(result.Blobs));
    }

    [Theory]
    [InlineData(".SIGNATURE.P7S")]
    [InlineData(".signature.p7s.bak")]
    [InlineData("signature.p7s")]
    [InlineData("/.signature.p7s")]
    public void Entry_name_must_match_exactly(string name)
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(Pattern(64), name));

        AssertNone(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void FromPackage_with_a_corrupt_signature_entry_is_unreadable()
    {
        var zip = SignedFixtures.SignedNupkg(Pattern(64));
        CorruptDataOf(zip, ".signature.p7s");

        var result = SignatureBlobReader.FromPackage(new MemoryStream(zip));

        Assert.Empty(result.Blobs);
        Assert.Equal(SignatureBlobReader.Unreadable, result.Problem);
    }

    // ZipArchive does not check CRC-32, so the deflate data itself is broken: 0xFF starts a block of the reserved type 3.
    private static void CorruptDataOf(byte[] zip, string entryName)
    {
        var name = System.Text.Encoding.ASCII.GetBytes(entryName);
        for (var i = 0; i + 30 + name.Length <= zip.Length; i++)
        {
            if (BitConverter.ToUInt32(zip, i) == 0x04034b50 && zip.AsSpan(i + 30, name.Length).SequenceEqual(name))
            {
                Assert.Equal(8, BitConverter.ToUInt16(zip, i + 8));
                var data = i + 30 + BitConverter.ToUInt16(zip, i + 26) + BitConverter.ToUInt16(zip, i + 28);
                zip[data] = 0xFF;
                return;
            }
        }

        Assert.Fail($"No local header for {entryName}.");
    }

    [Fact]
    public void FromPackage_never_throws_on_mutated_or_truncated_input()
    {
        var random = new Random(20261207);
        var baseline = SignedFixtures.SignedNupkg(Pattern(300));

        for (var iteration = 0; iteration < 3000; iteration++)
        {
            var zip = (byte[])baseline.Clone();
            for (var mutation = random.Next(1, 5); mutation > 0; mutation--)
            {
                zip[random.Next(zip.Length)] = (byte)random.Next(256);
            }

            if (random.Next(3) == 0)
            {
                zip = zip[..random.Next(zip.Length)];
            }

            SignatureBlobs? result = null;
            var exception = Record.Exception(() => result = SignatureBlobReader.FromPackage(new MemoryStream(zip)));

            Assert.Null(exception);
            Assert.True(result!.Problem is null or "unreadable");
        }
    }

    [Fact]
    public void FromPackage_leaves_the_stream_open_after_a_hit()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(Pattern(64)));

        _ = SignatureBlobReader.FromPackage(stream);

        Assert.True(stream.CanRead);
        _ = stream.Length;
    }

    [Fact]
    public void FromPackage_leaves_the_stream_open_after_a_miss_and_after_a_failure()
    {
        using var zipless = new MemoryStream(SignedFixtures.SignedNupkg(signature: null));
        using var garbage = new MemoryStream(Pattern(100));

        _ = SignatureBlobReader.FromPackage(zipless);
        _ = SignatureBlobReader.FromPackage(garbage);

        Assert.True(zipless.CanRead);
        Assert.True(garbage.CanRead);
    }

    [Fact]
    public void Signature_entry_cap_is_one_mebibyte() =>
        Assert.Equal(1024 * 1024, SignatureBlobReader.MaxSignatureBytes);

    [Fact]
    public void Signature_entry_at_the_cap_is_read()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(new byte[SignatureBlobReader.MaxSignatureBytes]));

        var result = SignatureBlobReader.FromPackage(stream);

        Assert.Null(result.Problem);
        Assert.Equal(SignatureBlobReader.MaxSignatureBytes, Assert.Single(result.Blobs).Length);
    }

    [Fact]
    public void Signature_entry_one_byte_over_the_cap_is_unreadable()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(new byte[SignatureBlobReader.MaxSignatureBytes + 1]));

        AssertUnreadable(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Signature_entry_far_over_the_cap_is_unreadable()
    {
        using var stream = new MemoryStream(SignedFixtures.SignedNupkg(new byte[64 * 1024 * 1024]));

        AssertUnreadable(SignatureBlobReader.FromPackage(stream));
    }

    [Fact]
    public void Signature_entry_that_inflates_past_a_small_declared_length_is_never_read_past_the_cap()
    {
        // A deflate bomb: 8 MiB of zeros that the zip headers declare as 100 bytes.
        var zip = SignedFixtures.SignedNupkg(new byte[8 * 1024 * 1024]);
        DeclareUncompressedSize(zip, ".signature.p7s", 100);
        using var stream = new MemoryStream(zip);

        var result = SignatureBlobReader.FromPackage(stream);

        Assert.All(result.Blobs, blob => Assert.True(blob.Length <= SignatureBlobReader.MaxSignatureBytes));
    }

    // Rewrites the uncompressed size in the entry's local header and central directory record.
    private static void DeclareUncompressedSize(byte[] zip, string entryName, uint size)
    {
        var name = System.Text.Encoding.ASCII.GetBytes(entryName);
        var patched = 0;
        for (var i = 0; i + 4 <= zip.Length; i++)
        {
            var signature = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(i));
            var (sizeOffset, nameOffset) = signature switch
            {
                0x04034b50 => (22, 30),
                0x02014b50 => (24, 46),
                _ => (-1, -1),
            };
            if (sizeOffset < 0 || i + nameOffset + name.Length > zip.Length || !zip.AsSpan(i + nameOffset, name.Length).SequenceEqual(name))
            {
                continue;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(zip.AsSpan(i + sizeOffset), size);
            patched++;
        }

        Assert.Equal(2, patched);
    }
}
