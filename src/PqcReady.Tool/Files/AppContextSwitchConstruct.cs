using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// <c>&lt;AppContextSwitchOverrides value="..."&gt;</c> under <c>&lt;runtime&gt;</c>. The two TLS switches, when true, restore the pre-4.6
/// defaults, which allow SSL 3.0 and TLS 1.0.
/// </summary>
public sealed class AppContextSwitchConstruct : IConfigConstruct
{
    // Source: "Transport Layer Security (TLS) best practices with the .NET Framework" (learn.microsoft.com), which names both switches.
    private static readonly HashSet<string> LegacyTlsSwitches = new(StringComparer.Ordinal)
    {
        "Switch.System.Net.DontEnableSchUseStrongCrypto",
        "Switch.System.Net.DontEnableSystemDefaultTlsVersions",
    };

    internal static AlgorithmUse Tls10 { get; } = new("TLS", ProtocolVersion: "1.0");

    public IEnumerable<ConfigUse> Read(XDocument document) =>
        from element in ConfigElements.Named(document, "AppContextSwitchOverrides")
        where element.Parent?.Name.LocalName == "runtime"
        from entry in ((string?)element.Attribute("value") ?? string.Empty).Split(';')
        let parts = entry.Split('=', 2, StringSplitOptions.TrimEntries)
        where parts.Length == 2 && LegacyTlsSwitches.Contains(parts[0]) && bool.TryParse(parts[1], out var enabled) && enabled
        select new ConfigUse(Tls10, $"AppContextSwitchOverrides {parts[0]}=true", ConfigElements.Line(element));
}
