using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Follows a local to the value it holds. A local counts only when no assignment, deconstruction or <c>out</c>/<c>ref</c>
/// argument writes it after its declaration: any later write may change the value at the use. Searches stay in the
/// block, loop, <c>using</c> or switch section that declares the local, not the whole method body.
/// </summary>
internal static class LocalValues
{
    /// <summary>The unwrapped initializer of a local that is never written again; null otherwise.</summary>
    internal static IOperation? InitializerOf(ILocalReferenceOperation reference)
    {
        var scope = ScopeOf(reference.Local, reference);
        if (IsWritten(reference.Local, scope))
        {
            return null;
        }

        var initializer = scope.DescendantsAndSelf().OfType<IVariableDeclaratorOperation>()
            .FirstOrDefault(declarator => Same(declarator.Symbol, reference.Local))?.Initializer?.Value;
        return OperationMethods.Unwrap(initializer);
    }

    /// <summary>True when an assignment, deconstruction or <c>out</c>/<c>ref</c> argument replaces the local after its declaration.</summary>
    internal static bool IsWritten(ILocalReferenceOperation reference) =>
        IsWritten(reference.Local, ScopeOf(reference.Local, reference));

    /// <summary>The local that <paramref name="value"/> initializes or is assigned to; null when it goes anywhere else.</summary>
    internal static ILocalSymbol? LocalHolding(IOperation value)
    {
        var parent = value.Parent;
        while (parent is IConversionOperation or IParenthesizedOperation)
        {
            parent = parent.Parent;
        }

        return parent switch
        {
            IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator } => declarator.Symbol,
            ISimpleAssignmentOperation { Target: ILocalReferenceOperation target } => target.Local,
            _ => null,
        };
    }

    /// <summary>The innermost operation around <paramref name="inside"/> that declares <paramref name="local"/>; the root if none does.</summary>
    internal static IOperation ScopeOf(ILocalSymbol local, IOperation inside)
    {
        var operation = inside;
        while (!Declares(operation, local) && operation.Parent is { } parent)
        {
            operation = parent;
        }

        return operation;
    }

    /// <summary>Assignments to members of the local in its scope, such as <c>local.KeySize = n</c>: the assigned values.</summary>
    internal static IEnumerable<IOperation> MemberAssignments(ILocalSymbol local, IOperation inside, string member) =>
        ScopeOf(local, inside).DescendantsAndSelf().OfType<IAssignmentOperation>()
            .Where(assignment => assignment.Target switch
            {
                IPropertyReferenceOperation { Instance: ILocalReferenceOperation target } property =>
                    property.Property.Name == member && Same(target.Local, local),
                IFieldReferenceOperation { Instance: ILocalReferenceOperation target } field =>
                    field.Field.Name == member && Same(target.Local, local),
                _ => false,
            })
            .Select(assignment => assignment.Value);

    private static bool Declares(IOperation operation, ILocalSymbol local)
    {
        var locals = operation switch
        {
            IBlockOperation block => block.Locals,
            ILoopOperation loop => loop.Locals,
            IUsingOperation @using => @using.Locals,
            ISwitchCaseOperation section => section.Locals,
            ISwitchOperation @switch => @switch.Locals,
            ICatchClauseOperation @catch => @catch.Locals,
            _ => default,
        };
        return !locals.IsDefaultOrEmpty && locals.Any(candidate => Same(candidate, local));
    }

    private static bool IsWritten(ILocalSymbol local, IOperation scope) =>
        scope.DescendantsAndSelf().Any(operation => operation switch
        {
            IAssignmentOperation assignment => Targets(assignment.Target, local),
            IArgumentOperation { Parameter.RefKind: RefKind.Out or RefKind.Ref } argument => Targets(argument.Value, local),
            _ => false,
        });

    private static bool Targets(IOperation target, ILocalSymbol local) => target switch
    {
        ILocalReferenceOperation reference => Same(reference.Local, local),
        ITupleOperation tuple => tuple.Elements.Any(element => Targets(element, local)),
        IDeclarationExpressionOperation declaration => Targets(declaration.Expression, local),
        IConversionOperation conversion => Targets(conversion.Operand, local),
        _ => false,
    };

    private static bool Same(ISymbol? left, ISymbol right) => SymbolEqualityComparer.Default.Equals(left, right);
}
