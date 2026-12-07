using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class AesKeySizeAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC013,
        title: "AES key below 256 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC013.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => AnalyzeAssignment(operation, map), OperationKind.SimpleAssignment);
            start.RegisterOperationAction(operation => AnalyzeKeyArgument(operation, map), OperationKind.ObjectCreation);
            start.RegisterOperationAction(operation => AnalyzeKeyArgument(operation, map), OperationKind.Invocation);
        });
    }

    private static void AnalyzeAssignment(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (KeySizes.OfAssignment(assignment, map) is { } use)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, use, assignment.Syntax);
        }
        else if (map.Find(assignment.Target, ApiRole.KeyBytes) is { Algorithm: { } algorithm })
        {
            ReportKeyBytes(context, algorithm, ConstantValues.ByteLengthOf(assignment.Value, map), assignment.Syntax);
        }
    }

    private static void AnalyzeKeyArgument(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var call = context.Operation;

        // By parameter name: a named argument may come after the tag size in source order.
        if (map.Find(call, ApiRole.KeyBytes) is { Algorithm: { } algorithm, Parameter: { } parameter }
            && OperationMethods.ArgumentNamed(call, parameter) is { } key)
        {
            ReportKeyBytes(context, algorithm, ConstantValues.ByteLengthOf(key.Value, map), key.Value.Syntax);
        }
    }

    // Only real AES sizes: any other length throws at runtime and says nothing about strength.
    private static void ReportKeyBytes(OperationAnalysisContext context, string algorithm, int? bytes, SyntaxNode location)
    {
        if (bytes is 16 or 24 or 32)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm, KeySizeBits: bytes.Value * 8), location);
        }
    }
}
