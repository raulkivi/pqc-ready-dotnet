using System.Globalization;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>Builds certificate and key-material components. Key components never carry the key value.</summary>
public static class MaterialComponents
{
    private const string DateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    /// <summary><paramref name="copies"/> are the same certificate (same fingerprint) found in several files.</summary>
    public static CbomComponent Certificate(IReadOnlyList<CertificateRecord> copies, IReadOnlyList<LocatedFinding> findings)
    {
        var certificate = copies[0];
        var locations = copies.Select(c => c.Location).ToList();
        var properties = ClassificationProperties.From(FindingsFor(findings, FindingOrigin.Certificate, locations, certificate.PublicKey, certificate.Signature?.HashUse), certificate.Problem);
        var evidence = Evidence.From(locations);
        if (certificate.Sha256Fingerprint is not { } fingerprint)
        {
            return new CbomComponent(
                "cryptographic-asset",
                $"certificate:{certificate.Location.Path}",
                Path.GetFileName(certificate.Location.Path),
                CryptoProperties: new CbomCryptoProperties("certificate"),
                Evidence: evidence,
                Properties: properties);
        }

        var publicKeyRef = certificate.PublicKey is { } key ? AlgorithmAsset.From(key).BomRef : null;
        var signatureRef = certificate.Signature is { } signature ? AlgorithmAsset.From(signature).BomRef : null;
        var related = new[] { publicKeyRef, signatureRef }
            .OfType<string>()
            .Distinct(StringComparer.Ordinal)
            .Select(r => new CbomRelatedAsset("algorithm", r))
            .ToList();
        return new CbomComponent(
            "cryptographic-asset",
            $"certificate:sha256:{fingerprint}",
            CommonName(certificate.Subject) ?? Path.GetFileName(certificate.Location.Path),
            CryptoProperties: new CbomCryptoProperties(
                "certificate",
                CertificateProperties: new CbomCertificateProperties(
                    certificate.Subject,
                    certificate.Issuer,
                    Format(certificate.NotBefore),
                    Format(certificate.NotAfter),
                    signatureRef,
                    publicKeyRef,
                    "X.509",
                    new CbomHash("SHA-256", fingerprint),
                    related.Count == 0 ? null : related)),
            Evidence: evidence,
            Properties: properties);
    }

    public static CbomComponent Key(KeyRecord key, string bomRef, IReadOnlyList<LocatedFinding> findings)
    {
        var algorithmRef = key.Use is { } use ? AlgorithmAsset.From(use).BomRef : null;
        return new CbomComponent(
            "cryptographic-asset",
            bomRef,
            Path.GetFileName(key.Location.Path),
            CryptoProperties: new CbomCryptoProperties(
                "related-crypto-material",
                RelatedCryptoMaterialProperties: new CbomRelatedCryptoMaterialProperties(
                    MaterialType(key.Kind),
                    algorithmRef,
                    key.Use?.KeySizeBits,
                    key.Format,
                    algorithmRef is null ? null : [new CbomRelatedAsset("algorithm", algorithmRef)])),
            Evidence: Evidence.From([key.Location]),
            Properties: ClassificationProperties.From(FindingsFor(findings, FindingOrigin.Key, [key.Location], key.Use), key.Problem));
    }

    /// <summary>
    /// Origin is part of the match: a certificate, a key and a signature digest can share a location and an algorithm
    /// (a PEM bundle, a signed file), and each component owns only its own kind of finding.
    /// </summary>
    private static IEnumerable<LocatedFinding> FindingsFor(IReadOnlyList<LocatedFinding> findings, FindingOrigin origin, IReadOnlyList<FindingLocation> locations, params AlgorithmUse?[] uses) =>
        findings.Where(f => f.Origin == origin && locations.Contains(f.Location) && uses.Contains(f.Use));

    // The CycloneDX 1.7 type enum has no value for key-agreement parameters.
    private static string MaterialType(KeyKind kind) => kind switch
    {
        KeyKind.PrivateKey => "private-key",
        KeyKind.PublicKey => "public-key",
        _ => "other",
    };

    private static string? Format(DateTimeOffset? value) =>
        value?.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture);

    private static string? CommonName(string? subject)
    {
        if (subject is null)
        {
            return null;
        }

        foreach (var part in subject.Split(','))
        {
            var trimmed = part.Trim();
            if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed[3..];
            }
        }

        return subject.Length > 0 ? subject : null;
    }
}
