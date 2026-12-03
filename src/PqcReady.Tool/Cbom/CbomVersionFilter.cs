using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>
/// Downgrades a 1.7 document to 1.6 for consumers such as cbomkit. 1.6 sets <c>additionalProperties: false</c> on the
/// crypto property objects, so 1.7-only members must go; the registry curve becomes the free-text 1.6 <c>curve</c>.
/// </summary>
public static class CbomVersionFilter
{
    public static CbomDocument Apply(CbomDocument document, CbomVersion version) =>
        version == CbomVersion.V1_7 ? document : ToV16(document);

    public static CbomDocument ToV16(CbomDocument document) =>
        document with { SpecVersion = "1.6", Components = document.Components.Select(Component).ToList() };

    private static CbomComponent Component(CbomComponent component) =>
        component.CryptoProperties is { } crypto ? component with { CryptoProperties = Crypto(crypto) } : component;

    private static CbomCryptoProperties Crypto(CbomCryptoProperties crypto) => crypto with
    {
        AlgorithmProperties = crypto.AlgorithmProperties is { } algorithm
            ? algorithm with
            {
                AlgorithmFamily = null,
                EllipticCurve = null,
                Curve = algorithm.Curve ?? CurveName(algorithm.EllipticCurve),
            }
            : null,
        CertificateProperties = crypto.CertificateProperties is { } certificate
            ? certificate with { Fingerprint = null, RelatedCryptographicAssets = null }
            : null,
        RelatedCryptoMaterialProperties = crypto.RelatedCryptoMaterialProperties is { } material
            ? material with { RelatedCryptographicAssets = null }
            : null,
    };

    // Registry values are "<registry>/<name>"; 1.6 consumers expect the bare name.
    private static string? CurveName(string? registryValue) =>
        registryValue is null ? null : registryValue[(registryValue.IndexOf('/') + 1)..];
}
