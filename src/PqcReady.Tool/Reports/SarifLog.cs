using System.Text.Json.Serialization;

namespace PqcReady.Tool.Reports;

// The SARIF 2.1.0 subset GitHub code scanning reads.

public sealed record SarifLog(
    [property: JsonPropertyName("$schema")] string Schema,
    string Version,
    IReadOnlyList<SarifRun> Runs);

public sealed record SarifRun(SarifTool Tool, IReadOnlyList<SarifResult> Results, IReadOnlyDictionary<string, SarifUriBase>? OriginalUriBaseIds = null);

/// <summary>An <c>originalUriBaseIds</c> entry. No <c>uri</c>: the absolute checkout path would leak the user's directory.</summary>
public sealed record SarifUriBase(SarifMessage Description);

public sealed record SarifTool(SarifDriver Driver);

public sealed record SarifDriver(string Name, string Version, string InformationUri, IReadOnlyList<SarifRule> Rules);

public sealed record SarifRule(string Id, SarifMessage ShortDescription, string HelpUri);

public sealed record SarifResult(
    string RuleId,
    string Level,
    SarifMessage Message,
    IReadOnlyList<SarifLocation> Locations,
    IReadOnlyList<SarifSuppression>? Suppressions = null);

/// <summary>SARIF 2.1.0 section 3.27.23. <c>inSource</c> is a suppression in the code, which GitHub code scanning does not alert on.</summary>
public sealed record SarifSuppression(string Kind);

public sealed record SarifMessage(string Text);

public sealed record SarifLocation(SarifPhysicalLocation PhysicalLocation);

public sealed record SarifPhysicalLocation(SarifArtifactLocation ArtifactLocation, SarifRegion? Region = null);

public sealed record SarifArtifactLocation(string Uri, string? UriBaseId = null);

public sealed record SarifRegion(int StartLine, int? StartColumn = null);
