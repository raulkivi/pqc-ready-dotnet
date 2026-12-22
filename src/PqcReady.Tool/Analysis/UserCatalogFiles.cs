using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Text;
using PqcReady.Core;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// The user catalogs named with <c>--catalog</c> in one scan. They reach the analyzers as additional files, the same way as in the
/// IDE, and the entries whose type no project knows are kept for a warning.
/// </summary>
public sealed class UserCatalogFiles
{
    private readonly List<CatalogText> files;
    private readonly HashSet<string> knownTypes = new(StringComparer.Ordinal);

    public UserCatalogFiles(IEnumerable<string> paths) =>
        files = paths.Select(Path.GetFullPath).Distinct(StringComparer.Ordinal).Select(path => new CatalogText(path)).ToList();

    /// <summary>The project's options with the catalogs added; a file that the project names itself is not added twice.</summary>
    public AnalyzerOptions AddTo(AnalyzerOptions options)
    {
        var present = options.AdditionalFiles.Select(file => Path.GetFullPath(file.Path)).ToHashSet(StringComparer.Ordinal);
        return options.WithAdditionalFiles(options.AdditionalFiles.AddRange(files.Where(file => !present.Contains(file.Path))));
    }

    /// <summary>Remembers which entries name a type that <paramref name="compilation"/> has.</summary>
    public void Observe(Compilation compilation) =>
        knownTypes.UnionWith(files
            .SelectMany(file => file.Catalog.Entries)
            .Select(entry => entry.Api.Type)
            .Where(type => compilation.GetTypeByMetadataName(type) is not null));

    /// <summary>A mistyped type name matches nothing and would pass for a clean result, so each one is named after the scan.</summary>
    public IEnumerable<string> UnknownTypeWarnings() =>
        files.SelectMany(file => file.Catalog.Entries
            .Where(entry => !knownTypes.Contains(entry.Api.Type))
            .Select(entry => Message(file.Path, new UserCatalogError(entry.Line, $"type {entry.Api.Type} is not in any scanned project"))));

    public static string Message(string path, UserCatalogError error) => FormattableString.Invariant($"{path}({error.Line}): {error.Message}");

    private sealed class CatalogText(string path) : AdditionalText
    {
        private readonly SourceText text = SourceText.From(File.ReadAllText(path), Encoding.UTF8);

        public override string Path => path;

        public UserCatalog Catalog => field ??= UserCatalog.Parse(text.ToString());

        public override SourceText GetText(CancellationToken cancellationToken = default) => text;
    }
}
