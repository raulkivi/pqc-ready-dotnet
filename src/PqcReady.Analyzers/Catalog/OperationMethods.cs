using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Shared by the API-based rules so each registers for the same operation kinds.</summary>
internal static class OperationMethods
{
    internal static readonly OperationKind[] ApiUseKinds =
    {
        OperationKind.Invocation,
        OperationKind.ObjectCreation,
        OperationKind.PropertyReference,
    };

    /// <summary>The method, constructor or property an operation calls; null for other operations.</summary>
    internal static ISymbol? TargetOf(IOperation operation) => operation switch
    {
        IInvocationOperation invocation => invocation.TargetMethod,
        IObjectCreationOperation creation => creation.Constructor,
        IPropertyReferenceOperation reference => reference.Property,
        _ => null,
    };
}
