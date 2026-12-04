using System.Text.Json.Serialization;

namespace PqcReady.Tool.Cbom;

// CycloneDX 1.7 shapes plus the refs 1.7 deprecates; null members are not written. CbomVersionFilter projects onto one version.

public sealed record CbomDocument(
    string BomFormat,
    string SpecVersion,
    string SerialNumber,
    int Version,
    CbomMetadata Metadata,
    IReadOnlyList<CbomComponent> Components);

public sealed record CbomMetadata(string Timestamp, CbomTools Tools, CbomComponent Component, IReadOnlyList<CbomProperty>? Properties = null);

public sealed record CbomTools(IReadOnlyList<CbomComponent> Components);

public sealed record CbomComponent(
    string Type,
    [property: JsonPropertyName("bom-ref")] string? BomRef,
    string Name,
    string? Version = null,
    CbomCryptoProperties? CryptoProperties = null,
    CbomEvidence? Evidence = null,
    IReadOnlyList<CbomProperty>? Properties = null);

public sealed record CbomCryptoProperties(
    string AssetType,
    CbomAlgorithmProperties? AlgorithmProperties = null,
    CbomCertificateProperties? CertificateProperties = null,
    CbomRelatedCryptoMaterialProperties? RelatedCryptoMaterialProperties = null,
    CbomProtocolProperties? ProtocolProperties = null);

public sealed record CbomAlgorithmProperties(
    string Primitive,
    string? AlgorithmFamily = null,
    string? ParameterSetIdentifier = null,
    string? Curve = null,
    string? EllipticCurve = null,
    int? ClassicalSecurityLevel = null,
    int? NistQuantumSecurityLevel = null);

public sealed record CbomCertificateProperties(
    string? SubjectName,
    string? IssuerName,
    string? NotValidBefore,
    string? NotValidAfter,
    string? SignatureAlgorithmRef,
    string? SubjectPublicKeyRef,
    string CertificateFormat,
    CbomHash? Fingerprint = null,
    IReadOnlyList<CbomRelatedAsset>? RelatedCryptographicAssets = null);

public sealed record CbomRelatedCryptoMaterialProperties(
    string Type,
    string? AlgorithmRef = null,
    int? Size = null,
    string? Format = null,
    IReadOnlyList<CbomRelatedAsset>? RelatedCryptographicAssets = null);

public sealed record CbomProtocolProperties(string Type, string? Version);

public sealed record CbomHash(string Alg, string Content);

public sealed record CbomRelatedAsset(string Type, string Ref);

public sealed record CbomEvidence(IReadOnlyList<CbomOccurrence> Occurrences);

public sealed record CbomOccurrence(string Location, int? Line = null);

public sealed record CbomProperty(string Name, string Value);
