using System.Globalization;
using PqcReady.Core;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>An algorithm or protocol seen in code or key material; <see cref="Name"/> is its identity in the CBOM.</summary>
public sealed record AlgorithmAsset(string Name, AlgorithmUse Use, string? FamilyOverride = null)
{
    public static AlgorithmAsset From(AlgorithmUse use) => new(AlgorithmNames.Name(use), use);

    public static AlgorithmAsset From(SignatureAlgorithm signature) => new(signature.Name, signature.Use, signature.Family);

    public bool IsProtocol => Catalog.Find(Use.Algorithm)?.Primitive == Primitive.Protocol;

    public string BomRef => (IsProtocol ? "protocol:" : "algorithm:") + Name;
}

/// <summary>Builds the algorithm and protocol components.</summary>
public static class AlgorithmComponents
{
    public static CbomComponent Build(AlgorithmAsset asset, IReadOnlyList<LocatedFinding> findings, IEnumerable<FindingLocation> occurrences)
    {
        var row = Catalog.Find(asset.Use.Algorithm);
        var crypto = asset.IsProtocol
            ? new CbomCryptoProperties("protocol", ProtocolProperties: new CbomProtocolProperties("tls", asset.Use.ProtocolVersion))
            : new CbomCryptoProperties("algorithm", AlgorithmProperties: Properties(asset, row));
        return new CbomComponent(
            "cryptographic-asset",
            asset.BomRef,
            asset.Name,
            CryptoProperties: crypto,
            Evidence: Evidence.From(occurrences),
            Properties: ClassificationProperties.From(findings, row));
    }

    private static CbomAlgorithmProperties Properties(AlgorithmAsset asset, AlgorithmRow? row)
    {
        var use = asset.Use;
        var registryCurve = AlgorithmVocabulary.EllipticCurve(use.Curve);
        return new CbomAlgorithmProperties(
            AlgorithmVocabulary.Primitive(row),
            asset.FamilyOverride ?? row?.Family,
            ParameterSetIdentifier(use, row),
            Curve: registryCurve is null ? use.Curve : null,
            EllipticCurve: registryCurve,
            ClassicalSecurityLevel: AlgorithmVocabulary.ClassicalSecurityLevel(use),
            NistQuantumSecurityLevel: AlgorithmVocabulary.NistQuantumSecurityLevel(row, use));
    }

    private static string? ParameterSetIdentifier(AlgorithmUse use, AlgorithmRow? row) =>
        use.ParameterSet
        ?? Invariant(use.KeySizeBits)
        ?? (row?.Primitive == Primitive.Hash ? Invariant(use.HashOutputBits) : null);

    private static string? Invariant(int? value) => value?.ToString(CultureInfo.InvariantCulture);
}
