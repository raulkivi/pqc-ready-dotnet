using Microsoft.CodeAnalysis;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// The parameters a call can be matched to a helper by. A caller sees a constructed, reduced or partial form of the
/// method, so both sides are compared by its definition.
/// </summary>
internal static class HelperParameters
{
    /// <summary>
    /// The definition of a by-value <c>int</c> parameter of a method whose target the compiler fixes; null for other
    /// parameters. A virtual or interface call may run another body.
    /// </summary>
    internal static IParameterSymbol? DefinitionOf(IParameterSymbol parameter)
    {
        if (parameter is not { RefKind: RefKind.None, Type.SpecialType: SpecialType.System_Int32, ContainingSymbol: IMethodSymbol method }
            || method is not { IsVirtual: false, IsAbstract: false, IsOverride: false, IsExtern: false }
            || method.MethodKind is not (MethodKind.Ordinary or MethodKind.Constructor or MethodKind.LocalFunction or MethodKind.ReducedExtension))
        {
            return null;
        }

        // Visual Basic binds an extension call to the reduced method, which lacks the receiver parameter.
        var ordinal = method.ReducedFrom is null ? parameter.Ordinal : parameter.Ordinal + 1;
        method = (method.ReducedFrom ?? method).OriginalDefinition;
        return (method.PartialDefinitionPart ?? method).Parameters[ordinal];
    }

    /// <summary>
    /// True for a primary constructor. Its parameters are in scope in the whole type, so other members can test or
    /// change them.
    /// </summary>
    internal static bool IsPrimaryConstructor(IMethodSymbol method) =>
        method.MethodKind == MethodKind.Constructor
        && method.DeclaringSyntaxReferences.Any(declaration => method.ContainingType.DeclaringSyntaxReferences.Any(type =>
            type.SyntaxTree == declaration.SyntaxTree && type.Span == declaration.Span));
}
