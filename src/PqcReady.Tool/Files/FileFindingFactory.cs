using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>
/// Classifies keys found in files with the shared classifier. Severities come from the analyzers' defaults so
/// a file finding and a code finding for the same rule look the same.
/// </summary>
public sealed class FileFindingFactory(IReadOnlyDictionary<string, FindingSeverity> severities)
{
    /// <summary>The certificate key's findings, then the signature digest's (PQC011 below SHA-384, as for a hash in code).</summary>
    public IReadOnlyList<LocatedFinding> ForCertificate(CertificateRecord certificate) =>
        [.. KeyFindings(certificate), .. SignatureHashFindings(certificate)];

    public IReadOnlyList<LocatedFinding> ForKey(KeyRecord keyFile) =>
        keyFile.Use is { } key
            ? Classifier.Classify(key).Select(f => Located(f, key, keyFile.Location, FindingOrigin.Key)).ToList()
            : [];

    private IEnumerable<LocatedFinding> KeyFindings(CertificateRecord certificate) =>
        certificate.PublicKey is { } key
            // A certificate carrying a quantum-vulnerable key is PQC002, not the generic PQC001.
            ? Classifier.Classify(key)
                .Select(f => f.RuleId == RuleIds.PQC001 ? f with { RuleId = RuleIds.PQC002, Message = $"Certificate key: {f.Message}" } : f)
                .Select(f => Located(f, key, certificate.Location, FindingOrigin.Certificate))
            : [];

    private IEnumerable<LocatedFinding> SignatureHashFindings(CertificateRecord certificate) =>
        certificate.Signature?.HashUse is { } hash
            ? Classifier.Classify(hash)
                .Select(f => Located(f with { Message = $"Certificate signature: {f.Message}" }, hash, certificate.Location, FindingOrigin.Certificate))
            : [];

    private LocatedFinding Located(Finding finding, AlgorithmUse use, FindingLocation location, FindingOrigin origin) =>
        new(finding, use, severities.TryGetValue(finding.RuleId, out var severity) ? severity : FindingSeverity.Warning, location, origin);
}
