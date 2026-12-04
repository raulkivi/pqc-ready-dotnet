using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Testing;
using Microsoft.CodeAnalysis.VisualBasic.Testing;

namespace PqcReady.Analyzers.Tests;

/// <summary>Visual Basic twin of <see cref="AnalyzerVerifier"/>; reference sets and result helpers are shared.</summary>
internal static class VisualBasicAnalyzerVerifier
{
    internal static Task VerifyAsync<TAnalyzer>(string source, ReferenceAssemblies references, params DiagnosticResult[] expected)
        where TAnalyzer : DiagnosticAnalyzer, new()
    {
        var test = new VisualBasicAnalyzerTest<TAnalyzer, DefaultVerifier>
        {
            TestCode = source,
            ReferenceAssemblies = references,
        };
        test.ExpectedDiagnostics.AddRange(expected);
        return test.RunAsync();
    }
}
