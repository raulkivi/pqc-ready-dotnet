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

    /// <summary>The base every result URI is relative to: the root of the git work tree.</summary>
    public const string SourceRoot = "%SRCROOT%";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary><paramref name="ruleTitles"/> maps rule ids to descriptor titles; a rule without one is described by its classification.</summary>
    public static SarifLog Build(IReadOnlyList<LocatedFinding> findings, string toolName, string toolVersion, IReadOnlyDictionary<string, string> ruleTitles)
    {
        var rules = findings
            .DistinctBy(f => f.RuleId)
            .OrderBy(f => f.RuleId, StringComparer.Ordinal)
            .Select(f => new SarifRule(
                f.RuleId,
                new SarifMessage(ruleTitles.GetValueOrDefault(f.RuleId) ?? ClassificationNames.Title(f.Classification)),
                $"{RuleHelpBase}{f.RuleId}.md"))
            .ToList();
        var results = findings
            .OrderBy(f => f.Location.Path, StringComparer.Ordinal)
            .ThenBy(f => f.Location.Line)
            .ThenBy(f => f.Location.Column)
            .ThenBy(f => f.RuleId, StringComparer.Ordinal)
            .Select(Result)
            .ToList();
        var bases = new Dictionary<string, SarifUriBase>(StringComparer.Ordinal)
        {
            [SourceRoot] = new(new SarifMessage("The root of the git work tree that contains the scanned project.")),
        };
        return new SarifLog(SchemaUri, "2.1.0", [new SarifRun(new SarifTool(new SarifDriver(toolName, toolVersion, InformationUri, rules)), results, bases)]);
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
                        ArtifactLocation(finding.Location.Path),
                        finding.Location.Line is { } line ? new SarifRegion(line, finding.Location.Column) : null)),
                ],
            finding.IsSuppressed ? [new SarifSuppression("inSource")] : null);

    // A path outside the repository has no place under the source root, so it carries no base and GitHub does not map it.
    private static SarifArtifactLocation ArtifactLocation(string path) =>
        new(
            string.Join('/', path.Split('/').Select(Uri.EscapeDataString)),
            path.StartsWith(RepositoryPaths.ExternalPrefix, StringComparison.Ordinal) ? null : SourceRoot);
}
