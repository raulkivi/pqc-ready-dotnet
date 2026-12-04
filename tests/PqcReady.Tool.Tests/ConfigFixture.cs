using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

/// <summary>Writes a config file under a temp directory and returns its classified findings, so each construct test stays one XML snippet.</summary>
internal static class ConfigFixture
{
    public static IReadOnlyList<LocatedFinding> Findings(TempDirectory temp, string xml, string name = "web.config")
    {
        File.WriteAllText(temp.File(name), xml);
        var scan = ConfigFileScanner.Scan(Path.Combine(temp.Path, name));
        return new FileFindingFactory(new Dictionary<string, FindingSeverity>()).ForConfig(scan.Uses, name);
    }

    public static IEnumerable<(string Rule, int? Line)> RulesAndLines(IEnumerable<LocatedFinding> findings) =>
        findings.Select(f => (f.RuleId, f.Location.Line));
}
