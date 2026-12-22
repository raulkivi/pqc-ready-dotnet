using System.Globalization;
using System.Text;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Reports;

/// <summary>Renders <c>pqc-ready.md</c>. Generated, so it has a date header but no source line.</summary>
public static class MarkdownSummary
{
    public static string Render(ScanResult result, DateOnly date)
    {
        var text = new StringBuilder();
        text.Append(CultureInfo.InvariantCulture, $"# PQC readiness: {CellText.Markdown(result.TargetName)}\n\n");
        text.Append(CultureInfo.InvariantCulture, $"Last changed: {date:yyyy-MM-dd}\n");

        var classifications = SummaryTables.Classifications(result.Findings);
        var runtimeNames = SummaryTables.RuntimeNames(result.Findings);
        if (classifications.Count == 0 && runtimeNames.Rows.Count == 0)
        {
            text.Append("\n## Findings\n\nNone.\n");
        }

        foreach (var table in classifications)
        {
            AppendTable(text, table);
        }

        AppendTable(text, SummaryTables.Certificates(result.Certificates, result.Findings));
        AppendTable(text, SummaryTables.Keys(result.Keys, result.Findings));

        if (runtimeNames.Rows.Count > 0)
        {
            AppendTable(text, runtimeNames);
        }

        if (SummaryTables.UserCatalog(result.Findings) is { Rows.Count: > 0 } fromCatalog)
        {
            AppendTable(text, fromCatalog);
        }

        if (result.LoadFailures.Count > 0)
        {
            text.Append("\n## Projects that failed to load\n\n");
            foreach (var failure in result.LoadFailures)
            {
                text.Append(CultureInfo.InvariantCulture, $"- {CellText.Markdown(failure)}\n");
            }
        }

        AppendTable(text, SummaryTables.Coverage(result.Coverage));

        text.Append("\n## Limits\n\n").Append(SummaryTables.Limits).Append('\n');
        return text.ToString();
    }

    private static void AppendTable(StringBuilder text, Table table)
    {
        text.Append(CultureInfo.InvariantCulture, $"\n## {table.Title}\n\n");
        if (table.Rows.Count == 0)
        {
            text.Append("None found.\n");
            return;
        }

        text.Append("| ").AppendJoin(" | ", table.Headers).Append(" |\n");
        text.Append('|').AppendJoin("|", table.Headers.Select(_ => "---")).Append("|\n");
        foreach (var row in table.Rows)
        {
            text.Append("| ").AppendJoin(" | ", row.Select(CellText.Markdown)).Append(" |\n");
        }
    }
}
