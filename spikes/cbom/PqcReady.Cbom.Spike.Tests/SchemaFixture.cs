using System.Text.Json;
using System.Text.Json.Nodes;
using Json.Schema;

namespace PqcReady.Cbom.Spike.Tests;

/// <summary>Loads the vendored CycloneDX schemas into an offline registry so cross-file $refs resolve.</summary>
internal static class SchemaFixture
{
    private static readonly string[] Files =
    [
        "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json",
    ];

    public static string Path(string folder, string file) =>
        System.IO.Path.Combine(AppContext.BaseDirectory, folder, file);

    public static JsonSchema Load(string bomSchemaFile)
    {
        var options = new BuildOptions { SchemaRegistry = new SchemaRegistry() };
        foreach (var file in Files)
        {
            JsonSchema.FromText(File.ReadAllText(Path("schema", file)), options);
        }

        return JsonSchema.FromText(File.ReadAllText(Path("schema", bomSchemaFile)), options);
    }

    public static EvaluationResults Validate(JsonSchema schema, string json)
    {
        using var doc = JsonDocument.Parse(json);
        return schema.Evaluate(doc.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List });
    }

    public static string ReadFixture(string file) => File.ReadAllText(Path("fixtures", file));

    public static string Errors(EvaluationResults r) =>
        string.Join("; ", (r.Details ?? []).Where(d => d.Errors is not null)
            .SelectMany(d => d.Errors!.Select(e => $"{d.InstanceLocation}: {e.Value}")));

    public static JsonNode Mutate(string json, Action<JsonNode> change)
    {
        var node = JsonNode.Parse(json)!;
        change(node);
        return node;
    }
}
