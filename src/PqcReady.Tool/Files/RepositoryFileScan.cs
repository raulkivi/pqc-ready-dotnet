using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

public sealed record FileScanResult(
    IReadOnlyList<CertificateRecord> Certificates,
    IReadOnlyList<KeyRecord> Keys,
    IReadOnlyList<LocatedFinding> Findings,
    IReadOnlyList<string> Warnings);

/// <summary>Runs the certificate, key and config scanners under a directory and classifies what they find; paths stay relative to the repository root.</summary>
public sealed class RepositoryFileScan(FileFindingFactory factory, SkippedLinks? skipped = null)
{
    public FileScanResult Scan(string filesRoot, string repositoryRoot)
    {
        var certificates = new List<CertificateRecord>();
        var keys = new List<KeyRecord>();
        var findings = new List<LocatedFinding>();
        var warnings = new List<string>();
        foreach (var file in RepositoryFileWalker.Enumerate(filesRoot, skipped))
        {
            var location = new FindingLocation(RepositoryPaths.Relative(repositoryRoot, file));
            try
            {
                if (ConfigFileScanner.IsConfigFile(file))
                {
                    var config = ConfigFileScanner.Scan(file);
                    findings.AddRange(factory.ForConfig(config.Uses, location.Path));
                    if (config.Problem is { } problem)
                    {
                        warnings.Add($"{location.Path}: {problem}");
                    }

                    continue;
                }

                certificates.AddRange(CertificateFileScanner.Scan(file, location));
                keys.AddRange(KeyFileScanner.Scan(file, location));
            }
            catch (FileTooLargeException)
            {
                certificates.Add(new CertificateRecord(location, "unknown", Problem: CandidateFile.TooLarge));
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                if (ConfigFileScanner.IsConfigFile(file))
                {
                    warnings.Add($"{location.Path}: {CertificateFileScanner.Unreadable}");
                }
                else
                {
                    certificates.Add(new CertificateRecord(location, "unknown", Problem: CertificateFileScanner.Unreadable));
                }
            }
        }

        findings.AddRange(certificates.SelectMany(factory.ForCertificate));
        findings.AddRange(keys.SelectMany(factory.ForKey));
        return new FileScanResult(certificates, keys, findings, warnings);
    }
}
