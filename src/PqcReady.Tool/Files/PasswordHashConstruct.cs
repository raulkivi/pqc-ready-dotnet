using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// The password hashes under <c>&lt;system.web&gt;</c>: <c>&lt;membership hashAlgorithmType="..."&gt;</c> and
/// <c>&lt;credentials passwordFormat="..."&gt;</c>. Credentials with users and no format use SHA-1. A membership without a type
/// follows the <c>machineKey</c> validation, which the machineKey constructs report.
/// </summary>
public sealed class PasswordHashConstruct : IConfigConstruct
{
    private static readonly AlgorithmUse Sha1 = new("SHA-1", HashOutputBits: 160);
    private static readonly AlgorithmUse Md5 = new("MD5", HashOutputBits: 128);
    private static readonly AlgorithmUse Sha256 = new("SHA-2", HashOutputBits: 256);

    // Hashes of 384 bits and more are left out: they give no finding. "Clear" is not a hash.
    private static readonly Dictionary<string, AlgorithmUse> Hashes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["SHA1"] = Sha1,
        ["HMACSHA1"] = Sha1,
        ["MD5"] = Md5,
        ["HMACMD5"] = Md5,
        ["SHA256"] = Sha256,
        ["HMACSHA256"] = Sha256,
    };

    public IEnumerable<ConfigUse> Read(XDocument document) =>
        InSystemWeb(document, "membership").Select(element => Stated(element, "hashAlgorithmType"))
            .Concat(InSystemWeb(document, "credentials").Select(OfCredentials))
            .OfType<ConfigUse>();

    private static ConfigUse? OfCredentials(XElement element) =>
        element.Attribute("passwordFormat") is null && element.Elements().Any(child => child.Name.LocalName == "user")
            ? new ConfigUse(Sha1, "credentials without a passwordFormat, ASP.NET default", ConfigElements.Line(element))
            : Stated(element, "passwordFormat");

    private static ConfigUse? Stated(XElement element, string attribute) =>
        Hashes.TryGetValue((string?)element.Attribute(attribute) ?? string.Empty, out var use)
            ? new ConfigUse(use, ConfigElements.Describe(element, attribute), ConfigElements.Line(element))
            : null;

    private static IEnumerable<XElement> InSystemWeb(XDocument document, string name) =>
        ConfigElements.Named(document, name).Where(element => element.Ancestors().Any(ancestor => ancestor.Name.LocalName == "system.web"));
}
