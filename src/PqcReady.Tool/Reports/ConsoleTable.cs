namespace PqcReady.Tool.Reports;

/// <summary>Writes one table as aligned plain text: a blank line, the title, then padded rows.</summary>
public static class ConsoleTable
{
    private const string Indent = "  ";
    private const string Gap = "  ";

    public static void Write(Table table, TextWriter output)
    {
        output.WriteLine();
        output.WriteLine(table.Title);
        if (table.Rows.Count == 0)
        {
            output.WriteLine(Indent + "None found.");
            return;
        }

        // Cells can hold text from the scanned repository; a control character there would reach the terminal.
        var rows = table.Rows.Select(row => row.Select(CellText.Plain).ToList()).ToList();
        var widths = table.Headers
            .Select((header, column) => rows.Select(row => row[column].Length).Append(header.Length).Max())
            .ToList();
        WriteRow(table.Headers, widths, output);
        foreach (var row in rows)
        {
            WriteRow(row, widths, output);
        }
    }

    private static void WriteRow(IReadOnlyList<string> cells, IReadOnlyList<int> widths, TextWriter output) =>
        output.WriteLine(Indent + string.Join(Gap, cells.Select((cell, column) => cell.PadRight(widths[column]))).TrimEnd());
}
