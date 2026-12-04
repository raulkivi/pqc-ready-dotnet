using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Cbom;

/// <summary>Builds the CycloneDX CBOM for a scan and serializes it.</summary>
public static class CbomWriter
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        // A file for tools, not HTML: keep '+' and quotes in subject names readable.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static CbomDocument Build(ScanResult result, CbomRun run, CbomVersion version)
    {
        var components = AlgorithmComponentSet.From(result)
            .Concat(CertificateComponentsOf(result))
            .Concat(KeyComponentsOf(result))
            .OrderBy(c => c.BomRef, StringComparer.Ordinal)
            .ToList();
        var document = new CbomDocument(
            "CycloneDX",
            "1.7",
            $"urn:uuid:{run.SerialNumber:D}",
            1,
            new CbomMetadata(
                run.Timestamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                new CbomTools([new CbomComponent("application", BomRef: null, run.ToolName, run.ToolVersion)]),
                new CbomComponent("application", $"application:{result.TargetName}", result.TargetName),
                CoverageProperties.From(result.Coverage)),
            components);
        return CbomVersionFilter.Apply(document, version);
    }

    public static string Serialize(CbomDocument document) => JsonSerializer.Serialize(document, Json);

    public static CbomDocument Deserialize(string json) =>
        JsonSerializer.Deserialize<CbomDocument>(json, Json) ?? throw new JsonException("Empty CBOM.");

    private static IEnumerable<CbomComponent> CertificateComponentsOf(ScanResult result) =>
        result.Certificates
            .GroupBy(c => c.Sha256Fingerprint ?? $"file:{c.Location.Path}", StringComparer.Ordinal)
            .Select(copies => MaterialComponents.Certificate(copies.ToList(), result.Findings));

    private static IEnumerable<CbomComponent> KeyComponentsOf(ScanResult result)
    {
        // A password-less PKCS#12 file carries the private key of its certificate.
        var pkcs12Keys = result.Certificates
            .Where(c => c.HasPrivateKey && c.PublicKey is not null)
            .Select(c => new KeyRecord(c.Location, KeyKind.PrivateKey, c.Format, c.PublicKey));
        return result.Keys.Concat(pkcs12Keys)
            .GroupBy(k => k.Location.Path, StringComparer.Ordinal)
            .SelectMany(file => file.Select((key, index) =>
                MaterialComponents.Key(key, index == 0 ? $"key:{file.Key}" : $"key:{file.Key}#{index + 1}", result.Findings)));
    }
}
