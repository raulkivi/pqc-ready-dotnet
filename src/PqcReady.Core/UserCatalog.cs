using System.Xml;
using System.Xml.Linq;

namespace PqcReady.Core;

/// <summary>
/// A user catalog file: the crypto wrappers of a user's own libraries. It names algorithms of the built-in catalog and cannot change
/// a classification, a minimum size or a built-in API.
/// </summary>
public sealed record UserCatalog(IReadOnlyList<UserApiEntry> Entries, IReadOnlyList<UserCatalogError> Errors)
{
    public const string FileName = "pqc-ready.catalog.xml";

    /// <summary>The value of <see cref="DiagnosticProperties.Source"/> on a finding that an entry gave.</summary>
    public const string Source = "user-catalog";

    private const string Root = "pqcReadyCatalog";
    private const string Version = "1";

    /// <summary>The name itself, or a name that ends with it after a dot, such as <c>acme.pqc-ready.catalog.xml</c>.</summary>
    public static bool IsCatalogFile(string path)
    {
        // Path.GetFileName keeps a backslash on Linux, and a build may pass a Windows path.
        var name = path.Substring(path.LastIndexOfAny(new[] { '/', '\\' }) + 1);
        return name.Equals(FileName, StringComparison.OrdinalIgnoreCase) || name.EndsWith("." + FileName, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Never throws for a wrong file: a wrong entry is an error and the other entries still count.</summary>
    public static UserCatalog Parse(string text)
    {
        XElement root;
        try
        {
            root = Load(text);
        }
        catch (XmlException exception)
        {
            return Unusable(Math.Max(1, exception.LineNumber), exception.Message);
        }

        if (root.Name != Root)
        {
            return Unusable(LineOf(root), $"the root element must be <{Root}> without a namespace");
        }

        if ((string?)root.Attribute("version") != Version)
        {
            return Unusable(LineOf(root), $"<{Root}> needs version=\"{Version}\", the only version this release reads");
        }

        var entries = new List<UserApiEntry>();
        var errors = new List<UserCatalogError>();
        foreach (var element in root.Elements())
        {
            if (UserApiReader.Read(element, out var problem) is { } api)
            {
                entries.Add(new UserApiEntry(api, LineOf(element)));
            }
            else
            {
                errors.Add(new UserCatalogError(LineOf(element), problem));
            }
        }

        return new UserCatalog(entries, errors);
    }

    private static XElement Load(string text)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        using var reader = XmlReader.Create(new StringReader(text), settings);
        return XDocument.Load(reader, LoadOptions.SetLineInfo).Root!;
    }

    private static UserCatalog Unusable(int line, string message) =>
        new(Array.Empty<UserApiEntry>(), new[] { new UserCatalogError(line, message) });

    private static int LineOf(IXmlLineInfo element) => element.LineNumber;
}
