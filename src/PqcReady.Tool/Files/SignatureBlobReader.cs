using System.Buffers.Binary;
using System.IO.Compression;

namespace PqcReady.Tool.Files;

/// <summary>PKCS#7 SignedData blobs found in an artifact. Problem is set when the signature area is malformed; Blobs is then empty.</summary>
public sealed record SignatureBlobs(IReadOnlyList<byte[]> Blobs, string? Problem = null)
{
    public static readonly SignatureBlobs None = new(Array.Empty<byte[]>());
}

/// <summary>Extracts PKCS#7 SignedData blobs from PE certificate tables and signed NuGet packages without trusting file offsets.</summary>
public static class SignatureBlobReader
{
    public const string Unreadable = "unreadable";

    /// <summary>Far above any real package signature, which is a few KiB; a larger entry is treated as a deflate bomb.</summary>
    public const int MaxSignatureBytes = 1024 * 1024;

    public static SignatureBlobs FromPortableExecutable(byte[] file)
    {
        using var stream = new MemoryStream(file, writable: false);
        return FromPortableExecutable(stream);
    }

    /// <summary>
    /// Reads only the headers and the certificate table of a seekable stream: the table sits at the end of a file of
    /// any size, so a large assembly costs no more memory than its signature.
    /// </summary>
    public static SignatureBlobs FromPortableExecutable(Stream file)
    {
        // Offsets and sizes read from a file are attacker-controlled; every sum is done
        // in long so a crafted uint32 cannot overflow the range checks.
        long length = file.Length;
        if (length < 0x40 || ByteAt(file, 0) != (byte)'M' || ByteAt(file, 1) != (byte)'Z')
        {
            return SignatureBlobs.None;
        }

        long peOffset = (int)UInt32At(file, 0x3C);
        if (peOffset < 0 || peOffset + 24 > length)
        {
            return SignatureBlobs.None;
        }

        if (ByteAt(file, peOffset) != (byte)'P' || ByteAt(file, peOffset + 1) != (byte)'E' || ByteAt(file, peOffset + 2) != 0 || ByteAt(file, peOffset + 3) != 0)
        {
            return SignatureBlobs.None;
        }

        long opt = peOffset + 24;
        if (opt + 2 > length)
        {
            return SignatureBlobs.None;
        }

        ushort magic = UInt16At(file, opt);
        long countOffset;
        long dirOffset;
        if (magic == 0x10B)
        {
            countOffset = opt + 92;
            dirOffset = opt + 128;
        }
        else if (magic == 0x20B)
        {
            countOffset = opt + 108;
            dirOffset = opt + 144;
        }
        else
        {
            return SignatureBlobs.None;
        }

        if (countOffset + 4 > length)
        {
            return SignatureBlobs.None;
        }

        uint rvaCount = UInt32At(file, countOffset);
        if (rvaCount < 5)
        {
            return SignatureBlobs.None;
        }

        if (dirOffset + 8 > length)
        {
            return SignatureBlobs.None;
        }

        long certOffset = UInt32At(file, dirOffset);
        long certSize = UInt32At(file, dirOffset + 4);
        if (certOffset == 0 || certSize == 0)
        {
            return SignatureBlobs.None;
        }

        long end = certOffset + certSize;
        if (end > length)
        {
            return UnreadableResult();
        }

        var blobs = new List<byte[]>();
        long pos = certOffset;
        while (pos < end)
        {
            if (end - pos < 8)
            {
                return UnreadableResult();
            }

            long dwLength = UInt32At(file, pos);
            ushort certType = UInt16At(file, pos + 6);
            // A blob past Array.MaxLength fits only in a file over 2 GiB; no real signature comes near it.
            if (dwLength < 8 || dwLength > end - pos || dwLength - 8 > Array.MaxLength)
            {
                return UnreadableResult();
            }

            if (certType == 2)
            {
                var blob = new byte[dwLength - 8];
                ReadAt(file, pos + 8, blob);
                blobs.Add(blob);
            }

            pos += (dwLength + 7) & ~7L;
        }

        return new SignatureBlobs(blobs);
    }

    /// <summary>Reads the .signature.p7s entry from a NuGet-style signed package stream.</summary>
    public static SignatureBlobs FromPackage(Stream package)
    {
        // ZipArchive reads the central directory lazily, so a malformed one throws from Entries, not the constructor.
        try
        {
            using var archive = new ZipArchive(package, ZipArchiveMode.Read, leaveOpen: true);
            var entry = archive.Entries.FirstOrDefault(e => e.FullName == ".signature.p7s");
            if (entry is null)
            {
                return SignatureBlobs.None;
            }

            if (entry.Length > MaxSignatureBytes)
            {
                return UnreadableResult();
            }

            // The declared length is attacker-controlled, so the read stops at the cap whatever the entry claims.
            using var bytes = entry.Open();
            var buffer = new byte[MaxSignatureBytes + 1];
            var read = bytes.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return read > MaxSignatureBytes ? UnreadableResult() : new SignatureBlobs([buffer[..read]]);
        }
        catch (InvalidDataException)
        {
            return UnreadableResult();
        }
    }

    private static SignatureBlobs UnreadableResult() => new([], Unreadable);

    // Every caller checks the range against the stream length first.
    private static void ReadAt(Stream file, long offset, Span<byte> buffer)
    {
        file.Position = offset;
        file.ReadExactly(buffer);
    }

    private static byte ByteAt(Stream file, long offset)
    {
        Span<byte> buffer = stackalloc byte[1];
        ReadAt(file, offset, buffer);
        return buffer[0];
    }

    private static ushort UInt16At(Stream file, long offset)
    {
        Span<byte> buffer = stackalloc byte[2];
        ReadAt(file, offset, buffer);
        return BinaryPrimitives.ReadUInt16LittleEndian(buffer);
    }

    private static uint UInt32At(Stream file, long offset)
    {
        Span<byte> buffer = stackalloc byte[4];
        ReadAt(file, offset, buffer);
        return BinaryPrimitives.ReadUInt32LittleEndian(buffer);
    }
}
