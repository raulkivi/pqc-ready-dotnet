using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// <c>&lt;machineKey validation="..." decryption="..."&gt;</c>: the HMAC hash or cipher that protects view state and forms tickets.
/// AES states no key size and DES is not in the catalog, so neither gives a use.
/// </summary>
public sealed class MachineKeyConstruct : IConfigConstruct
{
    // Values and meanings: the machineKey element documentation on learn.microsoft.com ("machineKey Element (ASP.NET Settings Schema)").
    private static readonly Dictionary<string, AlgorithmUse> Validations = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SHA1"] = new("SHA-1", HashOutputBits: 160),
        ["MD5"] = new("MD5", HashOutputBits: 128),
        ["HMACSHA256"] = new("SHA-2", HashOutputBits: 256),
        ["HMACSHA384"] = new("SHA-2", HashOutputBits: 384),
        ["HMACSHA512"] = new("SHA-2", HashOutputBits: 512),
        ["3DES"] = new("3DES"),
    };

    private static readonly Dictionary<string, AlgorithmUse> Decryptions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["3DES"] = new("3DES"),
    };

    private static readonly (string Attribute, Dictionary<string, AlgorithmUse> Uses)[] Attributes =
    [
        ("validation", Validations),
        ("decryption", Decryptions),
    ];

    public IEnumerable<ConfigUse> Read(XDocument document) =>
        from element in ConfigElements.Named(document, "machineKey")
        from read in Attributes
        let use = read.Uses.GetValueOrDefault((string?)element.Attribute(read.Attribute) ?? string.Empty)
        where use is not null
        select new ConfigUse(use, ConfigElements.Describe(element, read.Attribute), ConfigElements.Line(element));
}
