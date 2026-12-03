using System.Text.Json;
using System.Text.Json.Serialization;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Reports;

/// <summary>Writes <c>pqc-ready.sarif</c> covering code and file findings, with paths relative to the repository root.</summary>
public static class SarifWriter
{
    public const string SchemaUri = "https://json.schemastore.org/sarif-2.1.0.json";
    public const string InformationUri = "https://github.com/raulkivi/pqc-ready-dotnet";
    private const string RuleHelpBase = "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static SarifLog Build(IReadOnlyList<LocatedFinding> findings, string toolName, string toolVersion)
    {
        var rules = findings
            .DistinctBy(f => f.RuleId)
            .OrderBy(f => f.RuleId, StringComparer.Ordinal)
            .Select(f => new SarifRule(f.RuleId, new SarifMessage(ClassificationNames.Title(f.Classification)), $"{RuleHelpBase}{f.RuleId}.md"))
            .ToList();
        var results = findings
            .OrderBy(f => f.Location.Path, StringComparer.Ordinal)
            .ThenBy(f => f.Location.Line)
            .ThenBy(f => f.Location.Column)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .Select(Result)
            .ToList();
        return new SarifLog(SchemaUri, "2.1.0", [new SarifRun(new SarifTool(new SarifDriver(toolName, toolVersion, InformationUri, rules)), results)]);
    }

    public static string Serialize(SarifLog log) => JsonSerializer.Serialize(log, Json);

    public static SarifLog Deserialize(string json) =>
        JsonSerializer.Deserialize<SarifLog>(json, Json) ?? throw new JsonException("Empty SARIF log.");

    public static string Level(FindingSeverity severity) => severity switch
    {
        FindingSeverity.Error => "error",
        FindingSeverity.Warning => "warning",
        FindingSeverity.Info => "note",
        _ => "none",
    };

    private static SarifResult Result(LocatedFinding finding) =>
        new(
            finding.RuleId,
            Level(finding.Severity),
            new SarifMessage(finding.Finding.Message),
            finding.Location.Path.Length == 0
                ? []
                :
                [
                    new SarifLocation(new SarifPhysicalLocation(
                        new SarifArtifactLocation(finding.Location.Path),
                        finding.Location.Line is { } line ? new SarifRegion(line, finding.Location.Column) : null)),
                ]);
}
