using PqcReady.Tool.Cbom;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public class CbomVersionFilterTests
{
    private static CbomDocument Document(CbomCryptoProperties crypto) =>
        new("CycloneDX", "1.7", "urn:uuid:00000000-0000-4000-8000-000000000000", 1,
            new CbomMetadata("2026-12-03T00:00:00Z", new CbomTools([]), new CbomComponent("application", "application:x", "x")),
            [new CbomComponent("cryptographic-asset", "c", "c", CryptoProperties: crypto)]);

    [Fact]
    public void Version_17_keeps_algorithm_properties()
    {
        var algorithm = new CbomAlgorithmProperties("signature", "ECDSA", EllipticCurve: "nist/P-384");
        var filtered = CbomVersionFilter.Apply(Document(new CbomCryptoProperties("algorithm", algorithm)), CbomVersion.V1_7);
        Assert.Equal("1.7", filtered.SpecVersion);
        Assert.Equal(algorithm, filtered.Components[0].CryptoProperties!.AlgorithmProperties);
    }

    [Fact]
    public void Version_17_drops_the_deprecated_certificate_refs_and_keeps_related_assets()
    {
        var document = Document(new CbomCryptoProperties("certificate", CertificateProperties: new CbomCertificateProperties(
            "CN=a", "CN=a", null, null, "algorithm:x", "algorithm:y", "X.509",
            new CbomHash("SHA-256", new string('0', 64)), [new CbomRelatedAsset("algorithm", "algorithm:y")])));
        var certificate = CbomVersionFilter.Apply(document, CbomVersion.V1_7).Components[0].CryptoProperties!.CertificateProperties!;
        Assert.Null(certificate.SignatureAlgorithmRef);
        Assert.Null(certificate.SubjectPublicKeyRef);
        Assert.NotNull(certificate.Fingerprint);
        Assert.Equal([new CbomRelatedAsset("algorithm", "algorithm:y")], certificate.RelatedCryptographicAssets!);
    }

    [Fact]
    public void Version_17_drops_the_deprecated_key_material_algorithm_ref()
    {
        var document = Document(new CbomCryptoProperties("related-crypto-material", RelatedCryptoMaterialProperties:
            new CbomRelatedCryptoMaterialProperties("private-key", "algorithm:y", 2048, "PEM", [new CbomRelatedAsset("algorithm", "algorithm:y")])));
        var material = CbomVersionFilter.Apply(document, CbomVersion.V1_7).Components[0].CryptoProperties!.RelatedCryptoMaterialProperties!;
        Assert.Null(material.AlgorithmRef);
        Assert.Equal([new CbomRelatedAsset("algorithm", "algorithm:y")], material.RelatedCryptographicAssets!);
    }

    [Fact]
    public void Algorithm_family_and_registry_curve_become_the_16_curve()
    {
        var document = Document(new CbomCryptoProperties("algorithm", new CbomAlgorithmProperties("signature", "ECDSA", EllipticCurve: "nist/P-384")));
        var algorithm = CbomVersionFilter.ToV16(document).Components[0].CryptoProperties!.AlgorithmProperties!;
        Assert.Null(algorithm.AlgorithmFamily);
        Assert.Null(algorithm.EllipticCurve);
        Assert.Equal("P-384", algorithm.Curve);
    }

    [Fact]
    public void Certificate_fingerprint_and_related_assets_are_dropped()
    {
        var document = Document(new CbomCryptoProperties("certificate", CertificateProperties: new CbomCertificateProperties(
            "CN=a", "CN=a", null, null, "algorithm:x", "algorithm:y", "X.509",
            new CbomHash("SHA-256", new string('0', 64)), [new CbomRelatedAsset("algorithm", "algorithm:y")])));
        var filtered = CbomVersionFilter.ToV16(document);
        var certificate = filtered.Components[0].CryptoProperties!.CertificateProperties!;
        Assert.Equal("1.6", filtered.SpecVersion);
        Assert.Null(certificate.Fingerprint);
        Assert.Null(certificate.RelatedCryptographicAssets);
        Assert.Equal("algorithm:y", certificate.SubjectPublicKeyRef);
    }

    [Fact]
    public void Key_material_related_assets_are_dropped_but_algorithm_ref_stays()
    {
        var document = Document(new CbomCryptoProperties("related-crypto-material", RelatedCryptoMaterialProperties:
            new CbomRelatedCryptoMaterialProperties("private-key", "algorithm:y", 2048, "PEM", [new CbomRelatedAsset("algorithm", "algorithm:y")])));
        var material = CbomVersionFilter.ToV16(document).Components[0].CryptoProperties!.RelatedCryptoMaterialProperties!;
        Assert.Null(material.RelatedCryptographicAssets);
        Assert.Equal("algorithm:y", material.AlgorithmRef);
    }
}
