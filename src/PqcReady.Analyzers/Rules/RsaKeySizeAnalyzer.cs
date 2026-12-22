using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class RsaKeySizeAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC010,
        title: "RSA modulus below 3072 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Info,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC010.md");

    // The same rule for a size passed to a helper. The compilation-end tag tells the IDE that a finding appears only in a
    // build, so it must not cover the findings that Rule gives live.
    internal static readonly DiagnosticDescriptor HelperRule = new(
        RuleIds.PQC010,
        title: "RSA modulus below 3072 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Info,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC010.md",
        customTags: WellKnownDiagnosticTags.CompilationEnd);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule, HelperRule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            HelperKeySizes.Register(start, map, HelperRule, "RSA");
            start.RegisterOperationAction(operation => AnalyzeApi(operation, map), OperationKind.Invocation, OperationKind.ObjectCreation);
            start.RegisterOperationAction(operation => AnalyzeAssignment(operation, map), OperationKind.SimpleAssignment);
            start.RegisterOperationAction(operation => ParameterSetUses.Report(operation, map, Rule), OperationKind.PropertyReference);
            UserApiUses.Register(start, map, Rule);
        });
    }

    private static void AnalyzeApi(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var operation = context.Operation;
        var row = map.RowsFor(operation).FirstOrDefault(r => r.Role is ApiRole.KeyFactory or ApiRole.KeyBits);
        if (row?.Algorithm is not { } algorithm)
        {
            return;
        }

        if (OperationMethods.KeySizeArgument(operation, row.Parameter) is var (argument, bits))
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, new AlgorithmUse(algorithm, KeySizeBits: bits), argument.Value.Syntax);
            return;
        }

        // No size in the call: the type's documented default applies unless the method resizes or imports the key.
        if (row.Role == ApiRole.KeyFactory && KeyParameters.OfCreation(row, operation, map) is { KeySizeSource: AlgorithmUse.TypeDefault } defaulted)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, defaulted, operation.Syntax);
        }
    }

    private static void AnalyzeAssignment(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (KeySizes.OfAssignment(assignment, map) is { } use)
        {
            DiagnosticFactory.ReportIfClassified(context, Rule, use, assignment.Syntax);
        }
    }
}
