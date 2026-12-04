using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// A parameter set handed to a key factory, such as <c>MLKem.GenerateKey(MLKemAlgorithm.MLKem768)</c> or a composite
/// <c>CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss</c>. Each component is a use, so PQC021 sees the ML-DSA part and the
/// classical rules see the RSA, ECDSA or EdDSA part, all at the argument.
/// </summary>
internal static class ParameterSetUses
{
    /// <summary>Reports <paramref name="rule"/> for each component the classifier gives that rule.</summary>
    internal static void Report(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        foreach (var use in Of(context.Operation, map))
        {
            DiagnosticFactory.ReportIfClassified(context, rule, use, context.Operation.Syntax);
        }
    }

    // A bare reference such as "var a = MLKemAlgorithm.MLKem512;" says nothing about use, so only factory arguments count.
    private static IReadOnlyList<AlgorithmUse> Of(IOperation operation, AlgorithmApiMap map) =>
        operation is IPropertyReferenceOperation { Parent: IArgumentOperation { Parent: { } consumer } }
        && map.Find(operation, ApiRole.ParameterSet) is { } set
        && map.Find(consumer, ApiRole.KeyFactory) is not null
            ? set.Uses
            : Array.Empty<AlgorithmUse>();
}
