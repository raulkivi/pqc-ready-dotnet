using PqcReady.Core;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>Writes a config file under a temp directory and returns what it breaks or meets, so each construct test stays one XML snippet.</summary>
internal static class ConfigFixture
{
    /// <summary>The findings that need attention; <see cref="Approved"/> has the inventory entries.</summary>
    public static IReadOnlyList<LocatedFinding> Findings(TempDirectory temp, string xml, string name = "web.config") =>
        [.. All(temp, xml, name).Where(f => f.Classification != Classification.CnsaApproved)];

    public static IReadOnlyList<LocatedFinding> Approved(TempDirectory temp, string xml, string name = "web.config") =>
        [.. All(temp, xml, name).Where(f => f.Classification == Classification.CnsaApproved)];

    private static IReadOnlyList<LocatedFinding> All(TempDirectory temp, string xml, string name)
    {
        File.WriteAllText(temp.File(name), xml);
        var scan = ConfigFileScanner.Scan(Path.Combine(temp.Path, name));
        return new FileFindingFactory(new Dictionary<string, FindingSeverity>()).ForConfig(scan.Uses, name);
    }

    public static IEnumerable<(string Rule, int? Line)> RulesAndLines(IEnumerable<LocatedFinding> findings) =>
        findings.Select(f => (f.RuleId, f.Location.Line));
}
