using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class LegacyTlsProtocolAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC004,
        title: "Legacy TLS protocol version",
        messageFormat: "{0}",
        category: "PqcReady.LegacyTls",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC004.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => Analyze(operation, map), OperationKind.FieldReference);
        });
    }

    private static void Analyze(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var reference = (IFieldReferenceOperation)context.Operation;
        if (map.Find(reference, ApiRole.ProtocolVersion) is not { Label: { } label } row || ProtocolUse.IsInspectionOrRemoval(reference))
        {
            return;
        }

        var compared = row.Uses[0];
        if (FindingLookup.For(compared, Rule.Id) is { } finding)
        {
            // The classifier compares the numeric stand-in; the message and the reported use keep the real SSL label.
            var text = finding.Message.Replace("TLS " + compared.ProtocolVersion, label);
            var reported = label.StartsWith("SSL", StringComparison.Ordinal) ? compared with { ProtocolVersion = label } : compared;
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, reference.Syntax.GetLocation(), finding, reported, text));
        }
    }
}
