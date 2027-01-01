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

    /// <summary>The message leads with the element that produced the finding, so a report row names it beside the file and line.</summary>
    public IReadOnlyList<LocatedFinding> ForConfig(IEnumerable<ConfigUse> uses, string path) =>
        uses.SelectMany(configUse => Classifier.Classify(configUse.Use)
                .Select(f => Located(
                    f with { Message = $"{configUse.Source}: {f.Message}" },
                    configUse.Use,
                    new FindingLocation(path, configUse.Line > 0 ? configUse.Line : null),
                    FindingOrigin.Config)))
            .ToList();

    /// <summary>The signature digest's findings (PQC011 below SHA-384, as for a hash in code); the signature's certificates go through ForCertificate.</summary>
    public IReadOnlyList<LocatedFinding> ForSignature(SignatureRecord signature)
    {
        if (signature.Digest is not { } digest)
        {
            return [];
        }

        // The prefix names the format so a report row says which kind of signature the digest belongs to.
        var prefix = signature.Format == SignatureFileScanner.Authenticode ? "Authenticode signature: " : "Package signature: ";
        return Classifier.Classify(digest)
            .Select(f => Located(f with { Message = prefix + f.Message }, digest, signature.Location, FindingOrigin.Signature))
            .ToList();
    }

    private IEnumerable<LocatedFinding> KeyFindings(CertificateRecord certificate) =>
        certificate.PublicKey is { } key
            ? Classifier.Classify(key)
                .Select(OfCertificateKey)
                .Select(f => Located(f, key, certificate.Location, FindingOrigin.Certificate))
            : [];

    // A certificate carrying a quantum-vulnerable key is PQC002, not the generic PQC001. DSA keeps PQC007 and its error severity.
    private static Finding OfCertificateKey(Finding finding)
    {
        if (finding.RuleId is not (RuleIds.PQC001 or RuleIds.PQC007))
        {
            return finding;
        }

        var ruleId = finding.RuleId == RuleIds.PQC001 ? RuleIds.PQC002 : finding.RuleId;
        return finding with { RuleId = ruleId, Message = $"Certificate key: {finding.Message}" };
    }

    private IEnumerable<LocatedFinding> SignatureHashFindings(CertificateRecord certificate) =>
        certificate.Signature?.HashUse is { } hash
            ? Classifier.Classify(hash)
                .Select(f => Located(f with { Message = $"Certificate signature: {f.Message}" }, hash, certificate.Location, FindingOrigin.Certificate))
            : [];

    private LocatedFinding Located(Finding finding, AlgorithmUse use, FindingLocation location, FindingOrigin origin) =>
        new(finding, use, severities.TryGetValue(finding.RuleId, out var severity) ? severity : FindingSeverity.Warning, location, origin);
}
