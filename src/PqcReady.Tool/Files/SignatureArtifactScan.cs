using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>Reads the signatures of the given files and classifies their certificates and digests; paths stay relative to the repository root.</summary>
public sealed class SignatureArtifactScan(FileFindingFactory factory)
{
    public FileScanResult Scan(IEnumerable<string> artifacts, string repositoryRoot)
    {
        var certificates = new List<CertificateRecord>();
        var findings = new List<LocatedFinding>();
        var warnings = new List<string>();
        foreach (var artifact in artifacts)
        {
            var location = new FindingLocation(RepositoryPaths.Relative(repositoryRoot, artifact));
            try
            {
                var result = SignatureFileScanner.Scan(artifact, location);
                certificates.AddRange(result.Certificates);
                findings.AddRange(result.Certificates.SelectMany(factory.ForCertificate));
                findings.AddRange(result.Signatures.SelectMany(factory.ForSignature));
                if (result.Signatures.Any(s => s.Problem is not null))
                {
                    warnings.Add($"{location.Path}: unreadable signature");
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                warnings.Add($"{location.Path}: unreadable");
            }
        }

        return new FileScanResult(certificates, [], findings, warnings);
    }
}
