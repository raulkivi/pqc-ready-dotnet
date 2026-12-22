using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class EccCurveAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC012,
        title: "ECC curve other than P-384 or P-521",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC012.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => AnalyzeCall(operation, map), OperationKind.Invocation, OperationKind.ObjectCreation);
            start.RegisterOperationAction(operation => AnalyzeKeySize(operation, map), OperationKind.SimpleAssignment);
            start.RegisterOperationAction(operation => ParameterSetUses.Report(operation, map, Rule), OperationKind.PropertyReference);
            AlgorithmConstantUses.Register(start, map, Rule);
        });
    }

    private static void AnalyzeCall(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        if (map.Find(context.Operation, ApiRole.CurveKeySize) is { Algorithm: { } sized, Parameter: { } parameter }
            && OperationMethods.ArgumentNamed(context.Operation, parameter) is { } size
            && ConstantValues.CurveOfKeySize(size.Value) is { } named)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(sized, Curve: named), size.Value.Syntax);
            return;
        }

        var row = map.RowsFor(context.Operation).FirstOrDefault(r => r.Role is ApiRole.KeyFactory or ApiRole.CurveConsumer);
        if (row?.Algorithm is not { } algorithm)
        {
            return;
        }

        foreach (var argument in OperationMethods.ArgumentsOf(context.Operation))
        {
            // A consumer with a named parameter takes the curve name as a string (Bouncy Castle); others take an ECCurve
            // or ECParameters, which is reported here with the consuming call's algorithm.
            var curve = row.Parameter is null
                ? ConstantValues.CurveOf(argument.Value, map)
                : argument.Parameter?.Name == row.Parameter ? ConstantValues.CurveNamed(OperationMethods.StringOf(argument.Value)) : null;
            if (curve is not null)
            {
                DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm, Curve: curve), argument.Value.Syntax);
                return;
            }
        }
    }

    private static void AnalyzeKeySize(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (map.Find(assignment.Target, ApiRole.CurveKeySize) is { Algorithm: { } algorithm }
            && ConstantValues.CurveOfKeySize(assignment.Value) is { } curve
            && !ReplacedLater(assignment, map))
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm, Curve: curve), assignment.Syntax);
        }
    }

    // A later GenerateKey or ImportParameters replaces the key and its curve, and a later KeySize assignment replaces the
    // size; the earlier KeySize then names a key that is never used. Only a local in the same body is ordered, so a field,
    // property or parameter keeps the report at the KeySize line.
    private static bool ReplacedLater(IAssignmentOperation assignment, AlgorithmApiMap map)
    {
        if (OperationMethods.Unwrap((assignment.Target as IPropertyReferenceOperation)?.Instance) is not ILocalReferenceOperation { Local: var local })
        {
            return false;
        }

        return LocalValues.UnconditionallyAfter(assignment).Any(later => later switch
        {
            IInvocationOperation call => LocalValues.IsLocal(call.Instance, local) && map.Find(call, ApiRole.CurveConsumer) is not null,
            IAssignmentOperation { Target: IPropertyReferenceOperation target } =>
                LocalValues.IsLocal(target.Instance, local) && map.Find(target, ApiRole.CurveKeySize) is not null,
            _ => false,
        });
    }
}
