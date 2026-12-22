using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Algorithms selected by an XML Signature or XML Encryption URI. A framework constant such as <c>EncryptedXml.XmlEncTripleDESUrl</c>
/// is a use where its value is stored or passed on, because code often picks it in one statement and applies it in another. Any other
/// constant is a use only where an XML API takes it. Comparing a URI checks a document and selects nothing.
/// </summary>
internal static class XmlAlgorithmUses
{
    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        start.RegisterOperationAction(operation => AnalyzeConstant(operation, map, rule), OperationKind.FieldReference);
        start.RegisterOperationAction(operation => AnalyzeSelector(operation, map, rule), OperationKind.ObjectCreation, OperationKind.SimpleAssignment);
    }

    private static void AnalyzeConstant(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        if (map.Find(context.Operation, ApiRole.XmlAlgorithmName) is not null && IsSelected(context.Operation))
        {
            Report(context, rule, context.Operation);
        }
    }

    private static void AnalyzeSelector(OperationAnalysisContext context, AlgorithmApiMap map, DiagnosticDescriptor rule)
    {
        var value = context.Operation is ISimpleAssignmentOperation assignment
            ? map.Find(assignment.Target, ApiRole.XmlAlgorithmSelector) is null ? null : assignment.Value
            : map.Find(context.Operation, ApiRole.XmlAlgorithmSelector) is { Parameter: { } parameter }
                ? OperationMethods.ArgumentNamed(context.Operation, parameter)?.Value
                : null;

        // A framework constant is reported by AnalyzeConstant.
        if (value is not null && map.Find(value, ApiRole.XmlAlgorithmName) is null)
        {
            Report(context, rule, value);
        }
    }

    private static void Report(OperationAnalysisContext context, DiagnosticDescriptor rule, IOperation value)
    {
        if (OperationMethods.StringOf(value) is not { } uri)
        {
            return;
        }

        foreach (var use in XmlAlgorithmTable.Instance.Find(uri))
        {
            DiagnosticFactory.ReportIfClassified(context, rule, use, value.Syntax);
        }
    }

    private static bool IsSelected(IOperation constant)
    {
        var parent = constant.Parent;
        while (parent is IConversionOperation or IParenthesizedOperation)
        {
            parent = parent.Parent;
        }

        return parent switch
        {
            // The value of another constant is a use where that constant is used.
            IFieldInitializerOperation field => !field.InitializedFields.Any(initialized => initialized.IsConst),
            IVariableInitializerOperation { Parent: IVariableDeclaratorOperation declarator } => !declarator.Symbol.IsConst,
            IArgumentOperation { Parent: IInvocationOperation call } => call.TargetMethod.Name is not ("Equals" or "Compare" or "CompareOrdinal"),
            IVariableInitializerOperation or IPropertyInitializerOperation or IParameterInitializerOperation => true,
            IArgumentOperation or ISimpleAssignmentOperation or IReturnOperation or IConditionalOperation or ICoalesceOperation => true,
            IArrayInitializerOperation or ISwitchExpressionArmOperation => true,
            _ => false,
        };
    }
}
