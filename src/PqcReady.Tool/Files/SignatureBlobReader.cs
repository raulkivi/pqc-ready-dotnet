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

    // Offsets and sizes read from a file are attacker-controlled; every sum is done
    // in long so a crafted uint32 cannot overflow the range checks.
    public static SignatureBlobs FromPortableExecutable(byte[] file)
    {
        if (file.Length < 0x40 || file[0] != (byte)'M' || file[1] != (byte)'Z')
        {
            return SignatureBlobs.None;
        }

        long peOffset = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(0x3C, 4));
        if (peOffset < 0 || peOffset + 24 > file.Length)
        {
            return SignatureBlobs.None;
        }

        int pe = (int)peOffset;
        if (file[pe] != (byte)'P' || file[pe + 1] != (byte)'E' || file[pe + 2] != 0 || file[pe + 3] != 0)
        {
            return SignatureBlobs.None;
        }

        long opt = peOffset + 24;
        if (opt + 2 > file.Length)
        {
            return SignatureBlobs.None;
        }

        ushort magic = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan((int)opt, 2));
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

        if (countOffset + 4 > file.Length)
        {
            return SignatureBlobs.None;
        }

        uint rvaCount = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)countOffset, 4));
        if (rvaCount < 5)
        {
            return SignatureBlobs.None;
        }

        if (dirOffset + 8 > file.Length)
        {
            return SignatureBlobs.None;
        }

        long certOffset = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)dirOffset, 4));
        long certSize = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)dirOffset + 4, 4));
        if (certOffset == 0 || certSize == 0)
        {
            return SignatureBlobs.None;
        }

        long end = certOffset + certSize;
        if (end > file.Length)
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

            long dwLength = BinaryPrimitives.ReadUInt32LittleEndian(file.AsSpan((int)pos, 4));
            ushort certType = BinaryPrimitives.ReadUInt16LittleEndian(file.AsSpan((int)pos + 6, 2));
            if (dwLength < 8 || dwLength > end - pos)
            {
                return UnreadableResult();
            }

            if (certType == 2)
            {
                var blob = new byte[dwLength - 8];
                Array.Copy(file, pos + 8, blob, 0, blob.Length);
                blobs.Add(blob);
            }

            pos += (dwLength + 7) & ~7L;
        }

        return new SignatureBlobs(blobs);
    }

    /// <summary>Reads the .signature.p7s entry from a NuGet-style signed package stream.</summary>
    public static SignatureBlobs FromPackage(Stream package)
    {
        ZipArchive archive;
        try
        {
            archive = new ZipArchive(package, ZipArchiveMode.Read, leaveOpen: true);
        }
        catch (InvalidDataException)
        {
            return UnreadableResult();
        }

        using (archive)
        {
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                if (entry.FullName == ".signature.p7s")
                {
                    try
                    {
                        using Stream bytes = entry.Open();
                        using var buffer = new MemoryStream();
                        bytes.CopyTo(buffer);
                        return new SignatureBlobs(new[] { buffer.ToArray() });
                    }
                    catch (InvalidDataException)
                    {
                        return UnreadableResult();
                    }
                }
            }
        }

        return SignatureBlobs.None;
    }

    private static SignatureBlobs UnreadableResult() => new([], Unreadable);
}