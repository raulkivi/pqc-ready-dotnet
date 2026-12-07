using PqcReady.Tool.Model;

namespace PqcReady.Tool.Reports;

/// <summary>Prints the summary tables as aligned plain text.</summary>
public static class ConsoleSummary
{
    public static void Write(ScanResult result, TextWriter output)
    {
        output.WriteLine($"pqc-ready: {CellText.Plain(result.TargetName)}");
        var classifications = SummaryTables.Classifications(result.Findings);
        var runtimeNames = SummaryTables.RuntimeNames(result.Findings);
        if (classifications.Count == 0 && runtimeNames.Rows.Count == 0)
        {
            output.WriteLine();
            output.WriteLine("No findings.");
        }

        foreach (var table in classifications)
        {
            ConsoleTable.Write(table, output);
        }

        ConsoleTable.Write(SummaryTables.Certificates(result.Certificates, result.Findings), output);
        ConsoleTable.Write(SummaryTables.Keys(result.Keys, result.Findings), output);

        if (runtimeNames.Rows.Count > 0)
        {
            ConsoleTable.Write(runtimeNames, output);
        }

        output.WriteLine();
        output.WriteLine(SummaryTables.CoverageLine(result.Coverage));
        if (result.Coverage.IsPartial)
        {
            output.WriteLine("Scan is partial: projects that failed, were skipped or have unresolved references may hide findings.");
        }
    }
}
