using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// <c>&lt;machineKey validation="..."&gt;</c>: the HMAC hash that signs view state and forms tickets. The decryption attribute is not read:
/// AES does not state a key size and DES/3DES are not in the catalog.
/// </summary>
public sealed class MachineKeyConstruct : IConfigConstruct
{
    // Values and meanings: the machineKey element documentation on learn.microsoft.com ("machineKey Element (ASP.NET Settings Schema)").
    // 3DES and AES name a cipher for validation, not a hash, so they have no row.
    private static readonly Dictionary<string, AlgorithmUse> Hashes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SHA1"] = new("SHA-1", HashOutputBits: 160),
        ["MD5"] = new("MD5", HashOutputBits: 128),
        ["HMACSHA256"] = new("SHA-2", HashOutputBits: 256),
        ["HMACSHA384"] = new("SHA-2", HashOutputBits: 384),
        ["HMACSHA512"] = new("SHA-2", HashOutputBits: 512),
    };

    public IEnumerable<ConfigUse> Read(XDocument document) =>
        from element in ConfigElements.Named(document, "machineKey")
        let use = Hashes.GetValueOrDefault((string?)element.Attribute("validation") ?? string.Empty)
        where use is not null
        select new ConfigUse(use, ConfigElements.Describe(element, "validation"), ConfigElements.Line(element));
}
