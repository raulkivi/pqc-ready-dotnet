using System.Text.Json;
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

    public static string Errors(EvaluationResults results) =>
        string.Join("; ", (results.Details ?? []).Where(d => d.Errors is not null)
            .SelectMany(d => d.Errors!.Select(e => $"{d.InstanceLocation}: {e.Value}")));

    private static string SchemaPath(string file) => Path.Combine(AppContext.BaseDirectory, "schema", file);
}
