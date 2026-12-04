using System.Globalization;
using Microsoft.CodeAnalysis;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Finds what a compilation could not resolve: types, namespaces and assemblies that were not found, and metadata references
/// whose file is missing. Code that uses them is invisible to the analyzers.
/// </summary>
public static class UnresolvedReferences
{
    // C#: CS0246 type or namespace not found, CS0234 name not in namespace, CS0012 assembly not referenced,
    // CS0400 type not in the global namespace, CS0103 name does not exist.
    // Visual Basic: BC30002 type not defined, BC30451 name not declared, BC30456 not a member of, BC30652 assembly not referenced.
    private static readonly HashSet<string> NotFoundIds =
        ["CS0246", "CS0234", "CS0012", "CS0400", "CS0103", "BC30002", "BC30451", "BC30456", "BC30652"];

    /// <summary>Distinct keys, so a name used in many places counts once and a multi-targeted project can merge its sets.</summary>
    public static IReadOnlySet<string> Find(Project project, Compilation compilation)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var diagnostic in compilation.GetDiagnostics())
        {
            if (diagnostic.Severity == DiagnosticSeverity.Error && NotFoundIds.Contains(diagnostic.Id))
            {
                keys.Add($"{diagnostic.Id}:{diagnostic.GetMessage(CultureInfo.InvariantCulture)}");
            }
        }

        foreach (var reference in project.MetadataReferences.OfType<PortableExecutableReference>())
        {
            if (reference.FilePath is { } path && !File.Exists(path))
            {
                keys.Add($"missing-reference:{path}");
            }
        }

        return keys;
    }
}
