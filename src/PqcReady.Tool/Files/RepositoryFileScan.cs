using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

public sealed record FileScanResult(
    IReadOnlyList<CertificateRecord> Certificates,
    IReadOnlyList<KeyRecord> Keys,
    IReadOnlyList<LocatedFinding> Findings);

/// <summary>Runs both file scanners over the repository and classifies what they find.</summary>
public sealed class RepositoryFileScan(FileFindingFactory factory)
{
    public FileScanResult Scan(string repositoryRoot)
    {
        var certificates = new List<CertificateRecord>();
        var keys = new List<KeyRecord>();
        foreach (var file in RepositoryFileWalker.Enumerate(repositoryRoot))
        {
            var location = new FindingLocation(RepositoryPaths.Relative(repositoryRoot, file));
            try
            {
                certificates.AddRange(CertificateFileScanner.Scan(file, location));
                keys.AddRange(KeyFileScanner.Scan(file, location));
            }
            catch (IOException)
            {
                certificates.Add(new CertificateRecord(location, "unknown", Problem: CertificateFileScanner.Unreadable));
            }
            catch (UnauthorizedAccessException)
            {
                certificates.Add(new CertificateRecord(location, "unknown", Problem: CertificateFileScanner.Unreadable));
            }
        }

        var findings = certificates.SelectMany(factory.ForCertificate).Concat(keys.SelectMany(factory.ForKey)).ToList();
        return new FileScanResult(certificates, keys, findings);
    }
}
