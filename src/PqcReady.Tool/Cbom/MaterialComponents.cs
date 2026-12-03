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
        var properties = ClassificationProperties.From(FindingsFor(findings, locations, certificate.PublicKey), row: null, certificate.Problem);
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
                    key.Kind == KeyKind.PrivateKey ? "private-key" : "public-key",
                    algorithmRef,
                    key.Use?.KeySizeBits,
                    key.Format,
                    algorithmRef is null ? null : [new CbomRelatedAsset("algorithm", algorithmRef)])),
            Evidence: Evidence.From([key.Location]),
            Properties: ClassificationProperties.From(FindingsFor(findings, [key.Location], key.Use), row: null, key.Problem));
    }

    private static IEnumerable<LocatedFinding> FindingsFor(IReadOnlyList<LocatedFinding> findings, IReadOnlyList<FindingLocation> locations, AlgorithmUse? use) =>
        use is null
            ? []
            : findings.Where(f => f.Origin != FindingOrigin.Code && locations.Contains(f.Location) && f.Use == use);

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
