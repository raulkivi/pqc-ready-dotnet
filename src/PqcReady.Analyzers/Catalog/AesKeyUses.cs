using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// AES key sizes that code sets, passes as key bytes or gives to a helper. Shared by PQC013 and PQC022: the classifier decides
/// which of the two a size gets.
/// </summary>
internal static class AesKeyUses
{
    /// <summary><paramref name="helperRule"/> is <paramref name="rule"/> tagged as a compilation-end rule, for sizes passed to a helper.</summary>
    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule, DiagnosticDescriptor helperRule)
    {
        HelperKeySizes.Register(start, map, helperRule, "AES");
        start.RegisterOperationAction(operation => AnalyzeAssignment(operation, map, rule), OperationKind.SimpleAssignment);
        start.RegisterOperationAction(operation => AnalyzeKeyArgument(operation, map, rule), OperationKind.ObjectCreation, OperationKind.Invocation);
        start.RegisterOperationAction(operation => AnalyzeBouncyCastle(operation, map, rule), OperationKind.Invocation);
    }

    private static void AnalyzeAssignment(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (KeySizes.OfAssignment(assignment, map) is { } use)
        {
            DiagnosticFactory.ReportIfClassified(context, rule, use, assignment.Syntax);
        }
        else if (map.Find(assignment.Target, ApiRole.KeyBytes) is { Algorithm: { } algorithm })
        {
            ReportKeyBytes(context, rule, algorithm, ConstantValues.ByteLengthOf(assignment.Value, map), assignment.Syntax);
        }
    }

    private static void AnalyzeKeyArgument(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var call = context.Operation;

        // By parameter name: a named argument may come after the tag size in source order.
        if (map.Find(call, ApiRole.KeyBytes) is { Algorithm: { } algorithm, Parameter: { } parameter }
            && OperationMethods.ArgumentNamed(call, parameter) is { } key)
        {
            ReportKeyBytes(context, rule, algorithm, ConstantValues.ByteLengthOf(key.Value, map), key.Value.Syntax);
        }
    }

    private static void AnalyzeBouncyCastle(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var call = (IInvocationOperation)context.Operation;
        if (BouncyCastleKeys.Of(call, map) is var (use, location) && use.KeySizeBits is 128 or 192 or 256)
        {
            DiagnosticFactory.ReportIfClassified(context, rule, use, location);
        }
    }

    // Only real AES sizes: any other length throws at runtime and says nothing about strength.
    private static void ReportKeyBytes(OperationAnalysisContext context, DiagnosticDescriptor rule, string algorithm, int? bytes, SyntaxNode location)
    {
        if (bytes is 16 or 24 or 32)
        {
            DiagnosticFactory.ReportIfClassified(context, rule, new AlgorithmUse(algorithm, KeySizeBits: bytes.Value * 8), location);
        }
    }
}
