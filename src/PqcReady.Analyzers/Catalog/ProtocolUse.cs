using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Tells a protocol value that configures a connection from one that only inspects the negotiated version or removes a
/// version. PQC004 is about what the code asks for, so comparisons, flag tests, patterns, switch labels and values under a
/// bitwise negation (<c>&amp;= ~SecurityProtocolType.Tls</c>) are not findings.
/// </summary>
internal static class ProtocolUse
{
    internal static bool IsInspectionOrRemoval(IOperation value)
    {
        var parent = value.Parent;

        // Climb through conversions, parentheses, flag combinations and masks to the expression that consumes the value.
        var negated = false;
        while (IsFlagExpression(parent))
        {
            negated |= parent is IUnaryOperation;
            parent = parent!.Parent;
        }

        return negated || parent switch
        {
            IBinaryOperation binary => IsComparison(binary.OperatorKind),
            IArgumentOperation { Parent: IInvocationOperation call } => IsHasFlag(call.TargetMethod),
            IPatternOperation or IIsPatternOperation or ICaseClauseOperation or ISwitchExpressionArmOperation => true,
            _ => false,
        };
    }

    // C# writes the negation as ~ (BitwiseNegation); Visual Basic's Not on an enum is UnaryOperatorKind.Not.
    private static bool IsFlagExpression(IOperation? operation) => operation is IConversionOperation or IParenthesizedOperation
        or IBinaryOperation { OperatorKind: BinaryOperatorKind.Or or BinaryOperatorKind.And }
        or IUnaryOperation { OperatorKind: UnaryOperatorKind.BitwiseNegation or UnaryOperatorKind.Not };

    private static bool IsHasFlag(IMethodSymbol method) =>
        method.Name == nameof(Enum.HasFlag) && method.ContainingType.SpecialType == SpecialType.System_Enum;

    private static bool IsComparison(BinaryOperatorKind kind) => kind is
        BinaryOperatorKind.Equals or BinaryOperatorKind.NotEquals
        or BinaryOperatorKind.LessThan or BinaryOperatorKind.LessThanOrEqual
        or BinaryOperatorKind.GreaterThan or BinaryOperatorKind.GreaterThanOrEqual;
}
