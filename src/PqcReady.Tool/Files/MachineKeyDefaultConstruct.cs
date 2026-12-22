using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// The HMAC hash ASP.NET falls back to when <c>&lt;machineKey&gt;</c> states no <c>validation</c>, or when forms authentication runs
/// without a <c>&lt;machineKey&gt;</c>. The tickets are protected either way, so the default is a use although no attribute names it.
/// </summary>
public sealed class MachineKeyDefaultConstruct : IConfigConstruct
{
    // ASP.NET 4 added the SHA-2 hashes and made HMACSHA256 the default ("Cryptographic Improvements in ASP.NET 4.5, pt. 1",
    // devblogs.microsoft.com). Before that the choices were SHA1, MD5, 3DES and AES, with SHA1 as the default.
    private static readonly AlgorithmUse BeforeAspNet4 = new("SHA-1", HashOutputBits: 160);
    private static readonly AlgorithmUse FromAspNet4 = new("SHA-2", HashOutputBits: 256);

    public IEnumerable<ConfigUse> Read(XDocument document)
    {
        var use = TargetsAspNet4(document) ? FromAspNet4 : BeforeAspNet4;
        return from element in ElementsOnTheDefault(document)
               select new ConfigUse(use, $"{element.Name.LocalName} without a machineKey validation, ASP.NET default", ConfigElements.Line(element));
    }

    private static IEnumerable<XElement> ElementsOnTheDefault(XDocument document)
    {
        var machineKeys = ConfigElements.Named(document, "machineKey").ToList();

        // An external configSource may state the validation, so it is not known to be the default.
        return machineKeys.Count > 0
            ? machineKeys.Where(key => key.Attribute("validation") is null && key.Attribute("configSource") is null)
            : ConfigElements.Named(document, "authentication").Where(IsFormsAuthentication);
    }

    private static bool IsFormsAuthentication(XElement element) =>
        element.Parent?.Name.LocalName == "system.web"
        && string.Equals((string?)element.Attribute("mode"), "Forms", StringComparison.OrdinalIgnoreCase);

    // targetFramework exists from ASP.NET 4 on, and its project templates always write it.
    private static bool TargetsAspNet4(XDocument document) =>
        ConfigElements.Named(document, "compilation").Concat(ConfigElements.Named(document, "httpRuntime"))
            .Any(element => element.Attribute("targetFramework") is not null);
}
