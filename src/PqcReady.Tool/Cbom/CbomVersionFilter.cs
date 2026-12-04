using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>
/// Projects the built document, which carries the fields of both versions, onto one spec version.
/// 1.7 deprecates <c>signatureAlgorithmRef</c>, <c>subjectPublicKeyRef</c> and <c>algorithmRef</c> in favor of
/// <c>relatedCryptographicAssets</c>, so 1.7 output drops them. 1.6 sets <c>additionalProperties: false</c> on the crypto
/// property objects, so 1.7-only members must go there; the registry curve becomes the free-text 1.6 <c>curve</c>.
/// </summary>
public static class CbomVersionFilter
{
    public static CbomDocument Apply(CbomDocument document, CbomVersion version) =>
        version == CbomVersion.V1_7 ? ToV17(document) : ToV16(document);

    public static CbomDocument ToV17(CbomDocument document) =>
        document with { SpecVersion = "1.7", Components = document.Components.Select(c => Component(c, V17Crypto)).ToList() };

    public static CbomDocument ToV16(CbomDocument document) =>
        document with { SpecVersion = "1.6", Components = document.Components.Select(c => Component(c, V16Crypto)).ToList() };

    private static CbomComponent Component(CbomComponent component, Func<CbomCryptoProperties, CbomCryptoProperties> crypto) =>
        component.CryptoProperties is { } properties ? component with { CryptoProperties = crypto(properties) } : component;

    private static CbomCryptoProperties V17Crypto(CbomCryptoProperties crypto) => crypto with
    {
        CertificateProperties = crypto.CertificateProperties is { } certificate
            ? certificate with { SignatureAlgorithmRef = null, SubjectPublicKeyRef = null }
            : null,
        RelatedCryptoMaterialProperties = crypto.RelatedCryptoMaterialProperties is { } material
            ? material with { AlgorithmRef = null }
            : null,
    };

    private static CbomCryptoProperties V16Crypto(CbomCryptoProperties crypto) => crypto with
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
