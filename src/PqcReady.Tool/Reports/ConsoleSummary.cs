using PqcReady.Tool.Model;

namespace PqcReady.Tool.Reports;

/// <summary>What a baseline did to the shown findings: <paramref name="Hidden"/> were left out, <paramref name="Resolved"/> recorded ones are gone.</summary>
public sealed record BaselineSummary(int Hidden, int Resolved);

/// <summary>Prints the summary tables as aligned plain text.</summary>
public static class ConsoleSummary
{
    public static void Write(ScanResult result, TextWriter output, BaselineSummary? baseline = null)
    {
        output.WriteLine($"pqc-ready: {CellText.Plain(result.TargetName)}");
        var classifications = SummaryTables.Classifications(result.Findings);
        var runtimeNames = SummaryTables.RuntimeNames(result.Findings);
        if (classifications.Count == 0 && runtimeNames.Rows.Count == 0)
        {
            output.WriteLine();
            output.WriteLine(baseline is null ? "No findings." : "No new findings.");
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
        if (baseline is not null)
        {
            // A project that was not analyzed has no findings either, so only a full scan can say that one is gone.
            var resolved = result.Coverage.IsPartial ? string.Empty : $", {baseline.Resolved} no longer found";
            output.WriteLine($"Baseline: {Plural.Count(baseline.Hidden, "known finding")} not shown{resolved}");
        }

        output.WriteLine(SummaryTables.CoverageLine(result.Coverage));
        if (result.Coverage.IsPartial)
        {
            output.WriteLine("Scan is partial: projects that failed, were skipped or have unresolved references may hide findings.");
        }
    }
}
