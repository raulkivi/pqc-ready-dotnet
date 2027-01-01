using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Algorithms selected by a string: an XML Signature or XML Encryption URI, or a JSON Web Token name. A library constant such as
/// <c>EncryptedXml.XmlEncTripleDESUrl</c> or <c>SecurityAlgorithms.RsaSha256</c> is a use where its value is stored or passed on,
/// because code often picks it in one statement and applies it in another. Any other constant is a use only where an API of the
/// library takes it. Comparing a name checks a document or token and selects nothing. A static property that stands for a set of
/// algorithms, such as <c>SecurityAlgorithmSuite.Basic128</c>, is a use where a library constant would be.
/// </summary>
internal static class AlgorithmConstantUses
{
    private static readonly string[] Comparisons =
    {
        "Equals", "ReferenceEquals", "Compare", "CompareOrdinal", "CompareTo", "Contains", "ContainsKey", "IndexOf", "StartsWith", "EndsWith",
    };

    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        start.RegisterOperationAction(operation => AnalyzeConstant(operation, map, rule), OperationKind.FieldReference);
        start.RegisterOperationAction(operation => AnalyzeSuite(operation, map, rule), OperationKind.PropertyReference);
        start.RegisterOperationAction(operation => AnalyzeSelector(operation, map, rule), OperationKind.ObjectCreation, OperationKind.SimpleAssignment);
        DefaultAlgorithmUses.Register(start, map, rule);
    }

    private static void AnalyzeConstant(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        if (map.Find(context.Operation, ApiRole.AlgorithmConstant) is { } row && IsSelected(context.Operation))
        {
            Report(context, rule, row, context.Operation);
        }
    }

    private static void AnalyzeSuite(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        if (map.Find(context.Operation, ApiRole.AlgorithmSuite) is { } row && IsSelected(context.Operation))
        {
            Report(context, rule, row, ((IPropertyReferenceOperation)context.Operation).Property.Name, context.Operation);
        }
    }

    private static void AnalyzeSelector(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var assignment = context.Operation as ISimpleAssignmentOperation;
        foreach (var row in map.RowsFor(assignment?.Target ?? context.Operation).Where(row => row.Role == ApiRole.AlgorithmSelector))
        {
            var value = assignment is not null
                ? assignment.Value
                : row.Parameter is { } parameter ? OperationMethods.ArgumentNamed(context.Operation, parameter)?.Value : null;

            // A library constant is reported by AnalyzeConstant.
            if (value is not null && map.Find(value, ApiRole.AlgorithmConstant) is null)
            {
                Report(context, rule, row, value);
            }
        }
    }

    private static void Report(OperationAnalysisContext context, DiagnosticDescriptor rule, ApiRow row, IOperation value)
    {
        if (OperationMethods.StringOf(value) is { } name)
        {
            Report(context, rule, row, name, value);
        }
    }

    private static void Report(OperationAnalysisContext context, DiagnosticDescriptor rule, ApiRow row, string name, IOperation value)
    {
        foreach (var use in row.Names?.Find(name) ?? Array.Empty<AlgorithmUse>())
        {
            DiagnosticFactory.ReportIfClassified(context, rule, use, value.Syntax);
        }
    }

    /// <summary>True when the value is stored, returned or passed on; false when it is compared, named or asked for a member.</summary>
    internal static bool IsSelected(IOperation constant)
    {
        var parent = constant.Parent;
        while (parent is IConversionOperation or IParenthesizedOperation)
        {
            parent = parent.Parent;
        }

        // The list names what is not a selection, because a collection expression has no operation of its own in older compilers.
        return parent switch
        {
            null or IBinaryOperation or ICaseClauseOperation or IPatternOperation or INameOfOperation or IInterpolationOperation => false,

            // A member of the value itself, such as SecurityAlgorithms.RsaSha256.Equals(name) or SecurityAlgorithmSuite.Basic256.DefaultDigestAlgorithm.
            IInvocationOperation or IPropertyReferenceOperation or IConditionalAccessOperation => false,
            IArgumentOperation { Parent: IInvocationOperation call } => !Comparisons.Contains(call.TargetMethod.Name),

            // The value of another constant is a use where that constant is used.
            IFieldInitializerOperation field => !field.InitializedFields.Any(initialized => initialized.IsConst),
            IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator } => !declarator.Symbol.IsConst,
            _ => true,
        };
    }
}
