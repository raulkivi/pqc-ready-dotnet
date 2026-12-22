using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Tells whether an operation runs on every call of the method that contains it.</summary>
internal static class Execution
{
    /// <summary>
    /// True when no branch, loop, handler or lambda encloses <paramref name="operation"/> and no <c>return</c>,
    /// <c>goto</c> or <c>Exit Function</c> comes before it. A <c>throw</c> before it is accepted: a call that throws creates no key at all.
    /// </summary>
    internal static bool IsUnconditional(IOperation operation, IReadOnlyCollection<IOperation> body)
    {
        var current = operation;
        while (!body.Contains(current))
        {
            if (current.Parent is not { } parent || !AlwaysRuns(current, parent))
            {
                return false;
            }

            current = parent;
        }

        return !current.DescendantsAndSelf().Any(candidate => LeavesBefore(candidate, operation, current));
    }

    private static bool AlwaysRuns(IOperation child, IOperation parent) => parent switch
    {
        IConditionalOperation conditional => child == conditional.Condition,
        ISwitchOperation @switch => child == @switch.Value,
        ISwitchExpressionOperation @switch => child == @switch.Value,
        ICoalesceOperation coalesce => child == coalesce.Value,
        ICoalesceAssignmentOperation coalesce => child == coalesce.Target,
        IConditionalAccessOperation access => child == access.Operation,
        IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalAnd or BinaryOperatorKind.ConditionalOr } binary => child == binary.LeftOperand,
        ILoopOperation or ICatchClauseOperation or IAnonymousFunctionOperation or ILocalFunctionOperation => false,

        // A construct that Roslyn does not model may be a branch.
        _ => parent.Kind != OperationKind.None,
    };

    private static bool LeavesBefore(IOperation candidate, IOperation operation, IOperation root) =>
        (candidate is IReturnOperation || (candidate is IBranchOperation branch && !StaysInConstruct(branch)))
        && candidate.Syntax.Span.End <= operation.Syntax.SpanStart
        && !IsInNestedFunction(candidate, root);

    // "break" and "continue" end a loop or switch and go on. A "goto" and Visual Basic's "Exit Function" have a label of no enclosing construct.
    private static bool StaysInConstruct(IBranchOperation branch)
    {
        for (var current = branch.Parent; current is not null; current = current.Parent)
        {
            var labels = current switch
            {
                ILoopOperation loop => new[] { loop.ExitLabel, loop.ContinueLabel },
                ISwitchOperation @switch => new[] { @switch.ExitLabel },
                _ => Array.Empty<ILabelSymbol>(),
            };
            if (labels.Contains(branch.Target, SymbolEqualityComparer.Default))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsInNestedFunction(IOperation operation, IOperation root)
    {
        for (var current = operation; current is not null && current != root; current = current.Parent)
        {
            if (current is IAnonymousFunctionOperation or ILocalFunctionOperation)
            {
                return true;
            }
        }

        return false;
    }
}
