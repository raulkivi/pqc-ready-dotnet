using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class PqcAlgorithmInventoryAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC020,
        title: "Post-quantum algorithm present",
        messageFormat: "{0}",
        category: "PqcReady.Inventory",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC020.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.PostQuantum(start.Compilation);
            start.RegisterOperationAction(operation => Analyze(operation, map), OperationKind.Invocation, OperationKind.ObjectCreation);
        });
    }

    private static void Analyze(OperationAnalysisContext context, ResolvedApiMap map)
    {
        var target = OperationMethods.TargetOf(context.Operation);
        var algorithm = target is null ? null : map.Match(target);
        var use = algorithm is null ? null : new AlgorithmUse(algorithm);
        var finding = use is null ? null : FindingLookup.For(use, Rule.Id);
        if (finding is not null && use is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, context.Operation.Syntax.GetLocation(), finding, WithParameterSet(use, context.Operation), finding.Message));
        }
    }

    // The set is only structured data for the CBOM; the message and the finding stay about the algorithm.
    private static AlgorithmUse WithParameterSet(AlgorithmUse use, IOperation operation)
    {
        var arguments = operation switch
        {
            IInvocationOperation invocation => invocation.Arguments,
            IObjectCreationOperation creation => creation.Arguments,
            _ => ImmutableArray<IArgumentOperation>.Empty,
        };
        foreach (var argument in arguments)
        {
            if (argument.Value is IPropertyReferenceOperation reference
                && PqcParameterSets.Of(reference.Property) is var (algorithm, set)
                && algorithm == use.Algorithm)
            {
                return use with { ParameterSet = set };
            }
        }

        return use;
    }
}
