using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// WCF <c>&lt;message algorithmSuite="..."&gt;</c> under a binding's <c>&lt;security&gt;</c>, resolved by <see cref="WcfAlgorithmSuites"/>.
/// </summary>
public sealed class WcfAlgorithmSuiteConstruct : IConfigConstruct
{
    public IEnumerable<ConfigUse> Read(XDocument document) =>
        from element in ConfigElements.Named(document, "message")
        where element.Parent?.Name.LocalName == "security"
        let suite = WcfAlgorithmSuites.Find((string?)element.Attribute("algorithmSuite") ?? string.Empty)
        where suite is not null
        from use in suite.Uses
        select new ConfigUse(use, ConfigElements.Describe(element, "algorithmSuite"), ConfigElements.Line(element));
}
