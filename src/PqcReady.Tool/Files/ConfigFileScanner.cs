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

    public static ConfigScan Scan(string fullPath)
    {
        XDocument document;
        try
        {
            // A DOCTYPE is skipped, not expanded: a repository file is not trusted input.
            using var stream = File.OpenRead(fullPath);
            using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null });
            document = XDocument.Load(reader, LoadOptions.SetLineInfo);
        }
        catch (XmlException exception)
        {
            return new ConfigScan([], $"not well-formed XML (line {exception.LineNumber})");
        }

        return new ConfigScan(Constructs.SelectMany(c => c.Read(document)).OrderBy(u => u.Line).ToList());
    }
}
