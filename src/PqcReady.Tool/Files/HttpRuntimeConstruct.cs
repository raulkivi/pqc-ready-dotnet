using System.Xml.Linq;

namespace PqcReady.Tool.Files;

/// <summary><c>&lt;httpRuntime targetFramework="4.x"&gt;</c> below 4.7 leaves ASP.NET on the pre-4.7 TLS defaults.</summary>
public sealed class HttpRuntimeConstruct : IConfigConstruct
{
    // Source: "Transport Layer Security (TLS) best practices with the .NET Framework" (learn.microsoft.com): apps targeting
    // .NET Framework below 4.7 do not default to the system TLS versions.
    private static readonly Version FirstSystemDefaultTls = new(4, 7);

    public IEnumerable<ConfigUse> Read(XDocument document) =>
        from element in ConfigElements.Named(document, "httpRuntime")
        where Version.TryParse((string?)element.Attribute("targetFramework"), out var target) && target < FirstSystemDefaultTls
        select new ConfigUse(AppContextSwitchConstruct.Tls10, ConfigElements.Describe(element, "targetFramework"), ConfigElements.Line(element));
}
