using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Diffie-Hellman groups named by a library field, or given by a constant prime. Which fields and constructors count is
/// <see cref="ApiCatalog"/> data, and the primes are <see cref="DhGroups"/> data.
/// </summary>
internal static class DhGroupUses
{
    private const int Hexadecimal = 16;

    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        start.RegisterOperationAction(operation => AnalyzeField(operation, map, rule), OperationKind.FieldReference);
        start.RegisterOperationAction(operation => AnalyzePrime(operation, map, rule), OperationKind.ObjectCreation);
    }

    private static void AnalyzeField(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        if (map.Find(context.Operation, ApiRole.DhGroup) is { Algorithm: { } algorithm } && IsUsed(context.Operation))
        {
            DiagnosticFactory.ReportIfClassified(context, rule, new AlgorithmUse(algorithm), context.Operation.Syntax);
        }
    }

    private static void AnalyzePrime(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        if (map.Find(context.Operation, ApiRole.DhPrime) is { Parameter: { } parameter }
            && OperationMethods.ArgumentNamed(context.Operation, parameter)?.Value is { } prime
            && HexOf(LocalValues.ValueOf(prime), map) is { } hex
            && DhGroups.FindByPrime(hex) is { } group)
        {
            DiagnosticFactory.ReportIfClassified(context, rule, new AlgorithmUse(group.Algorithm), prime.Syntax);
        }
    }

    // Code that takes a group apart reads P once and G and Q beside it, so only P stands for the group.
    private static bool IsUsed(IOperation group) =>
        AlgorithmConstantUses.IsSelected(group.Parent is IPropertyReferenceOperation { Property.Name: "P" } prime ? prime : group);

    // The only int of the constructor with a string and an int is the radix.
    private static string? HexOf(IOperation? number, AlgorithmApiMap map) =>
        map.Find(number, ApiRole.BigInteger) is { Parameter: { } parameter }
        && OperationMethods.KeySizeArgument(number!)?.Bits == Hexadecimal
            ? OperationMethods.StringOf(OperationMethods.ArgumentNamed(number!, parameter)?.Value)
            : null;
}
