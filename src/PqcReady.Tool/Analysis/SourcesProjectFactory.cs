using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.VisualBasic;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Adds a project to an <see cref="AdhocWorkspace"/> with the options a .NET Framework project file would have supplied,
/// so the rest of the analysis cannot tell it from a project MSBuild loaded.
/// </summary>
public static class SourcesProjectFactory
{
    // The Debug configuration's symbols, as the MSBuild path scans Debug only.
    private static readonly string[] Symbols = ["DEBUG", "TRACE"];

    // The project-level imports of the Visual Studio templates for .NET Framework Visual Basic projects; code relies on them unqualified.
    private static readonly string[] VisualBasicImports =
    [
        "Microsoft.VisualBasic", "System", "System.Collections", "System.Collections.Generic", "System.Data",
        "System.Diagnostics", "System.Linq", "System.Xml.Linq", "System.Threading.Tasks",
    ];

    public static Project Add(AdhocWorkspace workspace, string name, string language, IEnumerable<string> files, IEnumerable<string> references)
    {
        var id = ProjectId.CreateNewId(name);
        var info = ProjectInfo.Create(
            id,
            VersionStamp.Create(),
            name,
            assemblyName: "PqcReadySources." + (language == LanguageNames.CSharp ? "CSharp" : "VisualBasic"),
            language,
            compilationOptions: CompilationOptions(language),
            parseOptions: ParseOptions(language),
            documents: files.Select(file => DocumentInfo.Create(
                DocumentId.CreateNewId(id, file),
                Path.GetFileName(file),
                loader: new FileTextLoader(file, Encoding.UTF8),
                filePath: file)),
            metadataReferences: references.Select(r => MetadataReference.CreateFromFile(r)));
        return workspace.AddProject(info);
    }

    private static CompilationOptions CompilationOptions(string language) => language == LanguageNames.CSharp
        ? new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true)
        : new VisualBasicCompilationOptions(OutputKind.DynamicallyLinkedLibrary, globalImports: GlobalImport.Parse(VisualBasicImports));

    private static ParseOptions ParseOptions(string language) => language == LanguageNames.CSharp
        ? new CSharpParseOptions(preprocessorSymbols: Symbols)
        : new VisualBasicParseOptions(preprocessorSymbols: Symbols.Select(s => new KeyValuePair<string, object>(s, true)));
}
