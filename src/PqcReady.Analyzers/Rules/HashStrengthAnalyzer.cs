using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class HashStrengthAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC011,
        title: "Hash below SHA-384",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC011.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => AnalyzeDirectUse(operation, map), OperationKind.Invocation, OperationKind.ObjectCreation, OperationKind.MethodReference);
            AlgorithmConstantUses.Register(start, map, Rule);
            start.RegisterOperationAction(operation => AnalyzeHashName(operation, map), OperationKind.PropertyReference);
        });
    }

    private static void AnalyzeDirectUse(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        if (map.Find(context.Operation, ApiRole.HashFactory) is { } hash)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, hash.Uses[0], context.Operation.Syntax);
        }
        else if (map.Find(context.Operation, ApiRole.DefaultHash) is { } fallback && !HasParameter(context.Operation, fallback.Parameter))
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, fallback.Uses[0], context.Operation.Syntax);
        }
        else if (NamedAlgorithm.Find(context.Operation, map) is { } named)
        {
            foreach (var use in named.Uses)
            {
                DiagnosticFactory.ReportIfClassified(context, Rule, use, context.Operation.Syntax);
            }
        }
    }

    private static bool HasParameter(IOperation operation, string? name) =>
        OperationMethods.TargetOf(operation) is IMethodSymbol method && method.Parameters.Any(parameter => parameter.Name == name);

    private static void AnalyzeHashName(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var reference = (IPropertyReferenceOperation)context.Operation;
        if (map.Find(reference, ApiRole.HashName) is { } hash
            && reference.Parent is IArgumentOperation { Parent: { } consumer }
            && map.Find(consumer, ApiRole.HashConsumer) is not null)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, hash.Uses[0], reference.Syntax);
        }
    }
}
