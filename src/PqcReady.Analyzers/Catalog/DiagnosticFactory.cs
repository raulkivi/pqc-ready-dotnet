using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Creates diagnostics that carry <see cref="DiagnosticProperties"/>, so consumers never parse message text.</summary>
internal static class DiagnosticFactory
{
    internal static Diagnostic Create(
        DiagnosticDescriptor descriptor,
        Location location,
        Finding finding,
        AlgorithmUse use,
        params object[] messageArgs) =>
        Diagnostic.Create(
            descriptor,
            location,
            DiagnosticProperties.From(finding, use).ToImmutableDictionary(),
            messageArgs);
}
