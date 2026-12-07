using System.Globalization;

namespace PqcReady.Tool.Reports;

/// <summary>Puts a count and its noun together so a report never says "1 projects".</summary>
public static class Plural
{
    /// <summary>Regular nouns only: the plural is the singular plus "s".</summary>
    public static string Count(int count, string singular) =>
        string.Create(CultureInfo.InvariantCulture, $"{count} {singular}{(count == 1 ? string.Empty : "s")}");
}
