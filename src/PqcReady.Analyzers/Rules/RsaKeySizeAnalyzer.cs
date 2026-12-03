using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class RsaKeySizeAnalyzer : DiagnosticAnalyzer
{
    private const string RsaType = "System.Security.Cryptography.RSA";
    private const string DsaType = "System.Security.Cryptography.DSA";

    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC010,
        title: "RSA modulus below 3072 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa1",
        defaultSeverity: DiagnosticSeverity.Info,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC010.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var map = AlgorithmApiMap.KeySized(start.Compilation);
            start.RegisterOperationAction(operation => AnalyzeApi(operation, map), OperationKind.Invocation, OperationKind.ObjectCreation);
        });
        context.RegisterOperationAction(AnalyzeAssignment, OperationKind.SimpleAssignment);
    }

    private static void AnalyzeApi(OperationAnalysisContext context, ResolvedApiMap map)
    {
        var target = OperationMethods.TargetOf(context.Operation);
        var algorithm = target is null ? null : map.Match(target);
        if (algorithm is null)
        {
            return;
        }

        var arguments = context.Operation switch
        {
            IInvocationOperation invocation => invocation.Arguments,
            IObjectCreationOperation creation => creation.Arguments,
            _ => ImmutableArray<IArgumentOperation>.Empty,
        };

        // Key-size parameters are the only int arguments of these APIs (RSA.Create, RSACng, RsaKeyGenerationParameters.strength).
        foreach (var argument in arguments)
        {
            if (argument.Parameter?.Type.SpecialType == SpecialType.System_Int32 && ConstantValues.IntOf(argument.Value) is { } bits)
            {
                Report(context, new AlgorithmUse(algorithm, KeySizeBits: bits), argument.Value.Syntax);
                return;
            }
        }

        // No size in the call: the type's documented default applies unless the method resizes or imports the key.
        if (KeyParameters.OfCreation(algorithm, context.Operation) is { KeySizeSource: AlgorithmUse.TypeDefault } defaulted)
        {
            Report(context, defaulted, context.Operation.Syntax);
        }
    }

    private static void AnalyzeAssignment(OperationAnalysisContext context)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (KeySizeAssignment.Read(assignment) is not { } read)
        {
            return;
        }

        var algorithm = KeySizeAssignment.DerivesFrom(read.Receiver, RsaType) ? "RSA"
            : KeySizeAssignment.DerivesFrom(read.Receiver, DsaType) ? "DSA"
            : null;
        if (algorithm is not null)
        {
            Report(context, new AlgorithmUse(algorithm, KeySizeBits: read.Bits), assignment.Syntax);
        }
    }

    private static void Report(OperationAnalysisContext context, AlgorithmUse use, SyntaxNode location)
    {
        var finding = FindingLookup.For(use, Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, location.GetLocation(), finding, use, finding.Message));
        }
    }
}
