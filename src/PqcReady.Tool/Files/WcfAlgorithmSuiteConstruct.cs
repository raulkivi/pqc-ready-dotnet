using System.Xml.Linq;
using PqcReady.Core;

namespace PqcReady.Tool.Files;

/// <summary>
/// WCF <c>&lt;message algorithmSuite="..."&gt;</c> under a binding's <c>&lt;security&gt;</c>. Each suite fixes a key-transport
/// algorithm, a digest and a symmetric cipher; the RSA key size is a negotiated minimum, so no size is stated.
/// </summary>
public sealed class WcfAlgorithmSuiteConstruct : IConfigConstruct
{
    private sealed record Suite(string Name, int? AesBits, int DigestBits, bool Rsa15);

    // Source: System.ServiceModel.Security.SecurityAlgorithmSuite documentation (learn.microsoft.com) and WS-SecurityPolicy 1.2
    // section 6.1. Base suites digest with SHA-1, *Sha256 with SHA-256; *Rsa15 transports keys with RSA PKCS#1 v1.5, the others with
    // RSA-OAEP. TripleDes suites use 3DES, which is not in the catalog, so they carry no cipher use. Default is documented as Basic256.
    private static readonly Suite[] Suites =
    [
        new("Default", 256, 160, false),
        new("Basic128", 128, 160, false),
        new("Basic128Rsa15", 128, 160, true),
        new("Basic128Sha256", 128, 256, false),
        new("Basic128Sha256Rsa15", 128, 256, true),
        new("Basic192", 192, 160, false),
        new("Basic192Rsa15", 192, 160, true),
        new("Basic192Sha256", 192, 256, false),
        new("Basic192Sha256Rsa15", 192, 256, true),
        new("Basic256", 256, 160, false),
        new("Basic256Rsa15", 256, 160, true),
        new("Basic256Sha256", 256, 256, false),
        new("Basic256Sha256Rsa15", 256, 256, true),
        new("TripleDes", null, 160, false),
        new("TripleDesRsa15", null, 160, true),
        new("TripleDesSha256", null, 256, false),
        new("TripleDesSha256Rsa15", null, 256, true),
    ];

    private static readonly Dictionary<string, Suite> ByName = Suites.ToDictionary(s => s.Name, StringComparer.OrdinalIgnoreCase);

    public IEnumerable<ConfigUse> Read(XDocument document) =>
        from element in ConfigElements.Named(document, "message")
        where element.Parent?.Name.LocalName == "security"
        let suite = ByName.GetValueOrDefault((string?)element.Attribute("algorithmSuite") ?? string.Empty)
        where suite is not null
        from use in Uses(suite)
        select new ConfigUse(use, ConfigElements.Describe(element, "algorithmSuite"), ConfigElements.Line(element));

    private static IEnumerable<AlgorithmUse> Uses(Suite suite)
    {
        // The catalog's "RSA" row is the PKCS#1 one; "RSA-KeyTransport" is RSAES-OAEP.
        yield return new AlgorithmUse(suite.Rsa15 ? "RSA" : "RSA-KeyTransport");
        yield return suite.DigestBits == 160 ? new AlgorithmUse("SHA-1", HashOutputBits: 160) : new AlgorithmUse("SHA-2", HashOutputBits: suite.DigestBits);
        if (suite.AesBits is { } bits)
        {
            yield return new AlgorithmUse("AES", KeySizeBits: bits);
        }
    }
}
