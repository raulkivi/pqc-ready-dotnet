using System.Xml;
using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>An algorithm a config element states. <paramref name="Source"/> names the element, so a report row says what produced it.</summary>
public sealed record ConfigUse(AlgorithmUse Use, string Source, int Line);

/// <summary>One config construct: reads the elements it knows and yields what they state.</summary>
public interface IConfigConstruct
{
    IEnumerable<ConfigUse> Read(XDocument document);
}

internal static class ConfigElements
{
    public static IEnumerable<XElement> Named(XDocument document, string name) =>
        document.Descendants().Where(e => e.Name.LocalName == name);

    public static int Line(XElement element) => element is IXmlLineInfo info && info.HasLineInfo() ? info.LineNumber : 0;

    public static string Describe(XElement element, string attribute) =>
        $"{element.Name.LocalName} {attribute}=\"{(string?)element.Attribute(attribute)}\"";
}
