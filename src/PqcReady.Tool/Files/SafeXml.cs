using System.Xml;
using System.Xml.Linq;

namespace PqcReady.Tool.Files;

/// <summary>Loads XML from the scanned repository, which is untrusted input: a DOCTYPE is skipped, never expanded or resolved.</summary>
public static class SafeXml
{
    /// <exception cref="XmlException">The file is not well-formed, or it uses an entity its skipped DTD would have defined.</exception>
    public static XDocument Load(string path, LoadOptions options = LoadOptions.None)
    {
        using var stream = File.OpenRead(path);
        using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null });
        return XDocument.Load(reader, options);
    }
}
