using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Files;

/// <summary>
/// Classifies keys found in files with the shared classifier. Severities come from the analyzers' defaults so
/// a file finding and a code finding for the same rule look the same.
/// </summary>
public sealed class FileFindingFactory(IReadOnlyDictionary<string, FindingSeverity> severities)
{
    public IReadOnlyList<LocatedFinding> ForCertificate(CertificateRecord certificate)
    {
        if (certificate.PublicKey is not { } key)
        {
            return [];
        }

        // A certificate carrying a quantum-vulnerable key is PQC002, not the generic PQC001.
        return Classifier.Classify(key)
            .Select(f => f.RuleId == RuleIds.PQC001 ? f with { RuleId = RuleIds.PQC002, Message = $"Certificate key: {f.Message}" } : f)
            .Select(f => Located(f, key, certificate.Location, FindingOrigin.Certificate))
            .ToList();
    }

    public IReadOnlyList<LocatedFinding> ForKey(KeyRecord keyFile) =>
        keyFile.Use is { } key
            ? Classifier.Classify(key).Select(f => Located(f, key, keyFile.Location, FindingOrigin.Key)).ToList()
            : [];

    private LocatedFinding Located(Finding finding, AlgorithmUse use, FindingLocation location, FindingOrigin origin) =>
        new(finding, use, severities.TryGetValue(finding.RuleId, out var severity) ? severity : FindingSeverity.Warning, location, origin);
}
