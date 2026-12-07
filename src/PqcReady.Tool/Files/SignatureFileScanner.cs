using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

public sealed record SignatureScanResult(IReadOnlyList<SignatureRecord> Signatures, IReadOnlyList<CertificateRecord> Certificates)
{
    public static readonly SignatureScanResult Empty = new([], []);
}

/// <summary>Reads Authenticode and NuGet package signatures. The signer's chain is walked inside the CMS only; no store, no network.</summary>
public static class SignatureFileScanner
{
    public const string Authenticode = "Authenticode";
    public const string PackageSignature = "NuGet package signature";

    public static bool IsSignable(string path) => FormatOf(path) is not null;

    public static SignatureScanResult Scan(string fullPath, FindingLocation location)
    {
        var format = FormatOf(fullPath);
        if (format is null)
        {
            return SignatureScanResult.Empty;
        }

        SignatureBlobs blobs;
        using (var stream = File.OpenRead(fullPath))
        {
            blobs = format == Authenticode ? SignatureBlobReader.FromPortableExecutable(stream) : SignatureBlobReader.FromPackage(stream);
        }

        if (blobs.Problem is not null)
        {
            return new SignatureScanResult([new SignatureRecord(location, format, Problem: SignatureBlobReader.Unreadable)], []);
        }

        var signatures = new List<SignatureRecord>();
        var certificates = new List<CertificateRecord>();
        foreach (var blob in blobs.Blobs)
        {
            signatures.Add(ReadBlob(blob, location, format, certificates));
        }

        return new SignatureScanResult(signatures, certificates);
    }

    private static string? FormatOf(string path) =>
        Path.GetExtension(path).ToLowerInvariant() switch
        {
            ".dll" or ".exe" => Authenticode,
            ".nupkg" => PackageSignature,
            _ => null,
        };

    private static SignatureRecord ReadBlob(byte[] blob, FindingLocation location, string format, List<CertificateRecord> certificates)
    {
        // Decode leaves embedded certificates and keys as raw bytes, so a malformed one throws later, while the chain is read.
        try
        {
            var cms = new SignedCms();
            cms.Decode(blob);
            if (cms.SignerInfos.Count == 0)
            {
                return new SignatureRecord(location, format);
            }

            var signer = cms.SignerInfos[0];
            certificates.AddRange(DescribeChain(cms, signer, location, format));
            return new SignatureRecord(location, format, AlgorithmOids.Digest(signer.DigestAlgorithm.Value));
        }
        catch (CryptographicException)
        {
            return new SignatureRecord(location, format, Problem: SignatureBlobReader.Unreadable);
        }
    }

    private static List<CertificateRecord> DescribeChain(SignedCms cms, SignerInfo signer, FindingLocation location, string format)
    {
        var records = new List<CertificateRecord>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var current = signer.Certificate;
        var candidates = cms.Certificates.Cast<X509Certificate2>().ToList();
        try
        {
            // Matching raw name bytes avoids X509Chain, which would consult system stores and possibly the network.
            while (current is not null && seen.Add(current.Thumbprint))
            {
                records.Add(CertificateFileScanner.Describe(current, location, format));
                if (current.SubjectName.RawData.AsSpan().SequenceEqual(current.IssuerName.RawData))
                {
                    break;
                }

                var issuerName = current.IssuerName.RawData;
                current = candidates.FirstOrDefault(c => c.SubjectName.RawData.AsSpan().SequenceEqual(issuerName));
            }
        }
        finally
        {
            foreach (var candidate in candidates)
            {
                candidate.Dispose();
            }

            signer.Certificate?.Dispose();
        }

        return records;
    }
}
