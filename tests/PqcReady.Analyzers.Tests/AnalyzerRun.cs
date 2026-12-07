using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.VisualBasic;

namespace PqcReady.Analyzers.Tests;

/// <summary>
/// Runs one analyzer over a snippet and returns the diagnostics themselves, because
/// <c>VerifyAnalyzerAsync</c> compares id, location and message but never <see cref="Diagnostic.Properties"/>.
/// </summary>
internal static class AnalyzerRun
{
    internal static Task<ImmutableArray<Diagnostic>> DiagnosticsAsync<TAnalyzer>(string source, Microsoft.CodeAnalysis.Testing.ReferenceAssemblies references)
        where TAnalyzer : DiagnosticAnalyzer, new() =>
        DiagnosticsAsync(source, references, new TAnalyzer());

    /// <summary>Several analyzers over one snippet, for a call that more than one rule reports.</summary>
    internal static async Task<ImmutableArray<Diagnostic>> DiagnosticsAsync(
        string source,
        Microsoft.CodeAnalysis.Testing.ReferenceAssemblies references,
        params DiagnosticAnalyzer[] analyzers)
    {
        var resolved = await references.ResolveAsync(LanguageNames.CSharp, CancellationToken.None);
        var compilation = CSharpCompilation.Create(
            "PropertiesTest",
            [CSharpSyntaxTree.ParseText(source)],
            resolved,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, allowUnsafe: true));
        return await compilation
            .WithAnalyzers([.. analyzers])
            .GetAnalyzerDiagnosticsAsync(CancellationToken.None);
    }

    internal static async Task<ImmutableArray<Diagnostic>> VisualBasicDiagnosticsAsync<TAnalyzer>(string source, Microsoft.CodeAnalysis.Testing.ReferenceAssemblies references)
        where TAnalyzer : DiagnosticAnalyzer, new()
    {
        var resolved = await references.ResolveAsync(LanguageNames.VisualBasic, CancellationToken.None);
        var compilation = VisualBasicCompilation.Create(
            "PropertiesTest",
            [VisualBasicSyntaxTree.ParseText(source)],
            resolved,
            new VisualBasicCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        return await compilation
            .WithAnalyzers([new TAnalyzer()])
            .GetAnalyzerDiagnosticsAsync(CancellationToken.None);
    }
}
