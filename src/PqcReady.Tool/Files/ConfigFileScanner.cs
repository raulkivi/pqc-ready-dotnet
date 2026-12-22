using System.Xml;
using System.Xml.Linq;

namespace PqcReady.Tool.Files;

/// <summary>What a config file states. <paramref name="Problem"/> is set when the XML could not be read.</summary>
public sealed record ConfigScan(IReadOnlyList<ConfigUse> Uses, string? Problem = null);

/// <summary>Reads the cryptography a .NET Framework config file states, which static code analysis never sees.</summary>
public static class ConfigFileScanner
{
    private static readonly IConfigConstruct[] Constructs =
    [
        new MachineKeyConstruct(),
        new MachineKeyDefaultConstruct(),
        new PasswordHashConstruct(),
        new WcfAlgorithmSuiteConstruct(),
        new AppContextSwitchConstruct(),
        new HttpRuntimeConstruct(),
    ];

    public static bool IsConfigFile(string path)
    {
        var name = Path.GetFileName(path);
        return name.Equals("web.config", StringComparison.OrdinalIgnoreCase)
            || name.Equals("app.config", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith(".exe.config", StringComparison.OrdinalIgnoreCase)
            || name.EndsWith(".dll.config", StringComparison.OrdinalIgnoreCase);
    }

    public const string TooLarge = "config file larger than 8 MiB, skipped";

    public static ConfigScan Scan(string fullPath)
    {
        // Checked before any read: the XML parser would otherwise load a repository's multi-gigabyte file into memory.
        if (new FileInfo(fullPath).Length > CandidateFile.MaxBytes)
        {
            return new ConfigScan([], TooLarge);
        }

        XDocument document;
        try
        {
            document = SafeXml.Load(fullPath, LoadOptions.SetLineInfo);
        }
        catch (XmlException exception)
        {
            return new ConfigScan([], $"not well-formed XML (line {exception.LineNumber})");
        }

        return new ConfigScan(Constructs.SelectMany(c => c.Read(document)).OrderBy(u => u.Line).ToList());
    }
}
