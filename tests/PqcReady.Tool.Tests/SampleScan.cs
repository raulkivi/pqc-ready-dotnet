using PqcReady.Core;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Cbom;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>A fixed scan result covering every component kind, built through the classifier so data stays real.</summary>
internal static class SampleScan
{
    public static readonly DateTimeOffset Timestamp = new(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);

    public static readonly CbomRun Run = new(Timestamp, new Guid("3f2c8a6e-0000-4000-8000-000000000001"), "pqc-ready", "0.1.0-test");

    public static readonly AlgorithmUse Rsa2048 = new("RSA", KeySizeBits: 2048);
    public static readonly AlgorithmUse EcdsaP256 = new("ECDSA", Curve: "P-256");
    public static readonly AlgorithmUse EcdsaP384 = new("ECDSA", Curve: "P-384");
    public static readonly AlgorithmUse Tls12 = new("TLS", ProtocolVersion: "1.2");
    public static readonly AlgorithmUse MlKem512 = new("ML-KEM", ParameterSet: "ML-KEM-512");
    public static readonly AlgorithmUse MlDsa87 = new("ML-DSA", ParameterSet: "ML-DSA-87");
    public static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);
    public static readonly AlgorithmUse Aes128 = new("AES", KeySizeBits: 128);

    /// <summary>A PQC005 finding: unknown classification, no algorithm.</summary>
    public static LocatedFinding RuntimeName(string path, int line) =>
        new(
            new Finding(RuleIds.PQC005, Classification.Unknown, DiagnosticFindingFactory.UnknownAlgorithm, "Algorithm name is not a compile-time constant; the algorithm cannot be classified", new Citation(string.Empty, string.Empty, string.Empty)),
            new AlgorithmUse(DiagnosticFindingFactory.UnknownAlgorithm),
            FindingSeverity.Info,
            new FindingLocation(path, line, 9));

    public static ScanResult Create()
    {
        var program = "src/App/Program.cs";
        var findings = new List<LocatedFinding>();
        findings.AddRange(Code(Rsa2048, program, 12, FindingSeverity.Warning));
        findings.AddRange(Code(Rsa2048, "src/App/Other.cs", 4, FindingSeverity.Warning));
        findings.AddRange(Code(EcdsaP256, program, 17, FindingSeverity.Warning));
        findings.AddRange(Code(Tls12, program, 15, FindingSeverity.Warning));
        findings.AddRange(Code(MlKem512, program, 20, FindingSeverity.Info));
        findings.AddRange(Code(Sha256, program, 16, FindingSeverity.Hidden));
        findings.AddRange(Code(Aes128, program, 18, FindingSeverity.Hidden));

        var serverCert = new CertificateRecord(
            new FindingLocation("certs/server.pem"), "PEM", "CN=server.test", "CN=server.test",
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new string('a', 64), Rsa2048, AlgorithmOids.Signature("1.2.840.113549.1.1.11"));
        var bundle = new CertificateRecord(
            new FindingLocation("certs/client.pfx"), "PKCS12", "CN=client.test", "CN=client.test",
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero),
            new string('b', 64), EcdsaP384, new SignatureAlgorithm("SHA384withECDSA", new AlgorithmUse("ECDSA", HashOutputBits: 384)),
            HasPrivateKey: true);
        var locked = new CertificateRecord(new FindingLocation("certs/locked.pfx"), "PKCS12", Problem: "password-protected");
        var rsaKey = new KeyRecord(new FindingLocation("keys/legacy.key"), KeyKind.PrivateKey, "PEM", Rsa2048);
        var mlDsaKey = new KeyRecord(new FindingLocation("keys/signer.pub"), KeyKind.PublicKey, "PEM", MlDsa87);
        var encrypted = new KeyRecord(new FindingLocation("keys/encrypted.pem"), KeyKind.PrivateKey, "PEM", null, "password-protected");

        var certificateFindings = new FileFindingFactory(new Dictionary<string, FindingSeverity>());
        findings.AddRange(certificateFindings.ForCertificate(serverCert));
        findings.AddRange(certificateFindings.ForCertificate(bundle));
        findings.AddRange(File(rsaKey.Location, Rsa2048, FindingOrigin.Key));
        findings.AddRange(File(mlDsaKey.Location, MlDsa87, FindingOrigin.Key));

        return new ScanResult("App", findings, [serverCert, bundle, locked], [rsaKey, mlDsaKey, encrypted], [], ScanCoverage.Empty);
    }

    private static IEnumerable<LocatedFinding> Code(AlgorithmUse use, string path, int line, FindingSeverity severity) =>
        Classifier.Classify(use).Select(f => new LocatedFinding(f, use, severity, new FindingLocation(path, line, 9)));

    private static IEnumerable<LocatedFinding> File(FindingLocation location, AlgorithmUse use, FindingOrigin origin) =>
        Classifier.Classify(use).Select(f => new LocatedFinding(
            origin == FindingOrigin.Certificate && f.RuleId == RuleIds.PQC001 ? f with { RuleId = RuleIds.PQC002 } : f,
            use,
            FindingSeverity.Warning,
            location,
            origin));
}
