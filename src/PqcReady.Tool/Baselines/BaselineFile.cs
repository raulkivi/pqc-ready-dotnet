using System.Text.Encodings.Web;
using System.Text.Json;

namespace PqcReady.Tool.Baselines;

/// <summary>
/// The JSON form of a <see cref="Baseline"/>. It is committed and reviewed, so it holds no date and no machine path, and the
/// same findings always give the same text.
/// </summary>
public static class BaselineFile
{
    private const int Version = 1;

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        NewLine = "\n",
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        // Keeps a non-ASCII path readable; the file is never embedded in HTML.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private sealed record Document(int Version, IReadOnlyList<BaselineEntry?>? Findings);

    public static string Serialize(Baseline baseline) => JsonSerializer.Serialize(new Document(Version, baseline.Entries), Json) + "\n";

    /// <exception cref="FormatException">The text is not a baseline this version reads.</exception>
    public static Baseline Parse(string json)
    {
        Document? document;
        try
        {
            document = JsonSerializer.Deserialize<Document>(json, Json);
        }
        catch (JsonException exception)
        {
            throw new FormatException($"not valid JSON: {exception.Message}", exception);
        }

        if (document?.Version != Version)
        {
            throw new FormatException($"expected \"version\": {Version}");
        }

        if (document.Findings is not { } findings)
        {
            throw new FormatException("\"findings\" is missing");
        }

        return new Baseline([.. findings.Select((entry, index) => entry is { Rule: not null, Algorithm: not null, Path: not null, Count: > 0 }
            ? entry
            : throw new FormatException($"entry {index + 1} needs \"rule\", \"algorithm\", \"path\" and a \"count\" above 0"))]);
    }
}
