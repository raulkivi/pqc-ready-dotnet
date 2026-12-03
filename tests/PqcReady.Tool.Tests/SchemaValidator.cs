using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;

namespace PqcReady.Tool.Tests;

/// <summary>Validates against the vendored CycloneDX schemas with an offline registry so cross-file $refs resolve.</summary>
internal static class SchemaValidator
{
    private static readonly string[] Dependencies =
    [
        "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json",
    ];

    public static EvaluationResults Validate(string bomSchemaFile, string json)
    {
        var options = new BuildOptions { SchemaRegistry = new SchemaRegistry() };
        foreach (var file in Dependencies)
        {
            JsonSchema.FromText(File.ReadAllText(SchemaPath(file)), options);
        }

        var schema = JsonSchema.FromText(File.ReadAllText(SchemaPath(bomSchemaFile)), options);
        using var document = JsonDocument.Parse(json);
        return schema.Evaluate(document.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
    }

    /// <summary>
    /// Validates a SARIF log against the vendored OASIS 2.1.0 schema. The file declares draft-04, which JsonSchema.Net does not load;
    /// it uses only keywords with the same meaning in draft-07, so the dialect is swapped in memory and the file stays unmodified.
    /// </summary>
    public static EvaluationResults ValidateSarif(string json)
    {
        var node = JsonNode.Parse(File.ReadAllText(SchemaPath("sarif-schema-2.1.0.json")))!.AsObject();
        node["$schema"] = "http://json-schema.org/draft-07/schema#";
        var schema = JsonSchema.FromText(node.ToJsonString());
        using var document = JsonDocument.Parse(json);
        return schema.Evaluate(document.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
    }

    public static string Errors(EvaluationResults results) =>
        string.Join("; ", (results.Details ?? []).Where(d => d.Errors is not null)
            .SelectMany(d => d.Errors!.Select(e => $"{d.InstanceLocation}: {e.Value}")));

    private static string SchemaPath(string file) => Path.Combine(AppContext.BaseDirectory, "schema", file);
}
