using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp, LanguageNames.VisualBasic)]
public sealed class QuantumVulnerableCertificateKeyAnalyzer : DiagnosticAnalyzer
{
    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC002,
        title: "Certificate request uses a quantum-vulnerable key",
        messageFormat: "{0}",
        category: "PqcReady.QuantumVulnerable",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC002.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        // Only the constructor: a later CreateSelfSigned on the same request is the same certificate, and on a
        // parameter, field or property the request's key is not visible, or was already reported where it was built.
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.For(start.Compilation);
            start.RegisterOperationAction(operation => AnalyzeCreation(operation, map), OperationKind.ObjectCreation);
        });
    }

    private static void AnalyzeCreation(OperationAnalysisContext context, AlgorithmApiMap map)
    {
        var creation = (IObjectCreationOperation)context.Operation;
        if (map.Find(creation, ApiRole.CertificateRequest) is null)
        {
            return;
        }

        foreach (var argument in creation.Arguments)
        {
            var type = OperationMethods.Unwrap(argument.Value)?.Type ?? argument.Parameter?.Type;
            if (map.FindType(type, ApiRole.CertificateKey) is { Algorithm: { } algorithm })
            {
                Report(context, algorithm, KeyParameters.OfKey(algorithm, argument.Value, map));
                return;
            }
        }
    }

    // The finding is the classifier's PQC001 for the key, so the citation and dates match PQC001 for the same algorithm.
    private static void Report(OperationAnalysisContext context, string algorithm, AlgorithmUse use)
    {
        if (FindingLookup.For(new AlgorithmUse(algorithm), RuleIds.PQC001) is { } finding)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(
                Rule,
                context.Operation.Syntax.GetLocation(),
                finding,
                use,
                Messages.QuantumVulnerableCertificate(Core.Catalog.Find(algorithm)!)));
        }
    }
}
