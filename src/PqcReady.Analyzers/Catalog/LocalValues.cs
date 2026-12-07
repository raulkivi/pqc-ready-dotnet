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

        // GetVariableInitializer also finds Visual Basic's "Dim x As New T()", whose initializer sits on the declaration.
        var initializer = scope.DescendantsAndSelf().OfType<IVariableDeclaratorOperation>()
            .FirstOrDefault(declarator => Same(declarator.Symbol, reference.Local))?.GetVariableInitializer()?.Value;
        return OperationMethods.Unwrap(initializer);
    }

    /// <summary>
    /// The unwrapped value, followed through locals that are never written again to the first value that is not a local;
    /// null when a local in the chain is written, has no initializer, or the chain loops.
    /// </summary>
    internal static IOperation? ValueOf(IOperation? operation)
    {
        operation = OperationMethods.Unwrap(operation);

        // "byte[] key = key;" binds in C# (CS0165) and Visual Basic (BC42104 warning); a loop is an unknown value.
        var visited = new HashSet<ILocalSymbol>(SymbolEqualityComparer.Default);
        while (operation is ILocalReferenceOperation reference)
        {
            if (!visited.Add(reference.Local))
            {
                return null;
            }

            operation = InitializerOf(reference);
        }

        return operation;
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

            // Visual Basic's "Dim x As New T()". "Dim a, b As New T()" gives each local its own object from one
            // initializer, so it names no single local.
            IVariableInitializerOperation { Parent: IVariableDeclarationOperation { Declarators.Length: 1 } declaration } =>
                declaration.Declarators[0].Symbol,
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

    /// <summary>
    /// Expression statements that run after <paramref name="from"/> whenever it runs: later siblings of it and of each
    /// enclosing statement, in the same method body. Statements nested in a branch, loop or lambda are left out because
    /// they may not run, or run at another time.
    /// </summary>
    internal static IEnumerable<IOperation> UnconditionallyAfter(IOperation from)
    {
        var current = from;
        while (current.Parent is { } parent && parent is not (IAnonymousFunctionOperation or ILocalFunctionOperation))
        {
            if (parent is IBlockOperation block)
            {
                foreach (var statement in block.Operations.SkipWhile(operation => operation != current).Skip(1))
                {
                    if (statement is IExpressionStatementOperation expression)
                    {
                        yield return OperationMethods.Unwrap(expression.Operation)!;
                    }
                }
            }

            current = parent;
        }
    }

    /// <summary>True when <paramref name="operation"/> is a reference to <paramref name="local"/>.</summary>
    internal static bool IsLocal(IOperation? operation, ILocalSymbol local) =>
        OperationMethods.Unwrap(operation) is ILocalReferenceOperation reference && Same(reference.Local, local);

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
