using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Tells a protocol value that configures a connection from one that only inspects the negotiated version.
/// PQC004 is about what the code asks for, so comparisons, patterns and switch labels are not findings.
/// </summary>
internal static class ProtocolUse
{
    internal static bool IsInspection(IOperation value)
    {
        var parent = value.Parent;

        // Climb through conversions, parentheses and flag combinations to the expression that consumes the value.
        while (parent is IConversionOperation or IParenthesizedOperation
            || parent is IBinaryOperation { OperatorKind: BinaryOperatorKind.Or })
        {
            parent = parent.Parent;
        }

        return parent switch
        {
            IBinaryOperation binary => IsComparison(binary.OperatorKind),
            IPatternOperation or IIsPatternOperation or ICaseClauseOperation or ISwitchExpressionArmOperation => true,
            _ => false,
        };
    }

    private static bool IsComparison(BinaryOperatorKind kind) => kind is
        BinaryOperatorKind.Equals or BinaryOperatorKind.NotEquals
        or BinaryOperatorKind.LessThan or BinaryOperatorKind.LessThanOrEqual
        or BinaryOperatorKind.GreaterThan or BinaryOperatorKind.GreaterThanOrEqual;
}
