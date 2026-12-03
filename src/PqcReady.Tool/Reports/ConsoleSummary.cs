using PqcReady.Tool.Model;

namespace PqcReady.Tool.Reports;

/// <summary>Prints the summary tables as aligned plain text.</summary>
public static class ConsoleSummary
{
    private const string Indent = "  ";
    private const string Gap = "  ";

    public static void Write(ScanResult result, TextWriter output)
    {
        output.WriteLine($"pqc-ready: {result.TargetName}");
        var classifications = SummaryTables.Classifications(result.Findings);
        if (classifications.Count == 0)
        {
            output.WriteLine();
            output.WriteLine("No findings.");
        }

        foreach (var table in classifications)
        {
            WriteTable(table, output);
        }

        WriteTable(SummaryTables.Certificates(result.Certificates, result.Findings), output);
        WriteTable(SummaryTables.Keys(result.Keys, result.Findings), output);
    }

    private static void WriteTable(Table table, TextWriter output)
    {
        output.WriteLine();
        output.WriteLine(table.Title);
        if (table.Rows.Count == 0)
        {
            output.WriteLine(Indent + "None found.");
            return;
        }

        var widths = table.Headers
            .Select((header, column) => table.Rows.Select(row => row[column].Length).Append(header.Length).Max())
            .ToList();
        WriteRow(table.Headers, widths, output);
        foreach (var row in table.Rows)
        {
            WriteRow(row, widths, output);
        }
    }

    private static void WriteRow(IReadOnlyList<string> cells, IReadOnlyList<int> widths, TextWriter output) =>
        output.WriteLine(Indent + string.Join(Gap, cells.Select((cell, column) => cell.PadRight(widths[column]))).TrimEnd());
}
