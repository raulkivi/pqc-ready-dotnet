using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class EccCurveAnalyzer : DiagnosticAnalyzer
{
    private const string EcDsaType = "System.Security.Cryptography.ECDsa";
    private const string EcdhType = "System.Security.Cryptography.ECDiffieHellman";
    private const string EcParametersType = "System.Security.Cryptography.ECParameters";

    // Bouncy Castle lookups by name; the algorithm is unknown at the lookup, and ECDSA and ECDH share the allowed curves.
    private static readonly string[] BouncyCastleLookups =
    {
        "Org.BouncyCastle.Asn1.X9.ECNamedCurveTable",
        "Org.BouncyCastle.Asn1.Sec.SecNamedCurves",
        "Org.BouncyCastle.Crypto.EC.CustomNamedCurves",
    };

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
        context.RegisterOperationAction(AnalyzeCall, OperationKind.Invocation, OperationKind.ObjectCreation);
        context.RegisterOperationAction(AnalyzeCurveAssignment, OperationKind.SimpleAssignment);
    }

    private static void AnalyzeCall(OperationAnalysisContext context)
    {
        var target = OperationMethods.TargetOf(context.Operation);
        var arguments = context.Operation switch
        {
            IInvocationOperation invocation => invocation.Arguments,
            IObjectCreationOperation creation => creation.Arguments,
            _ => default,
        };

        // An instance call such as GenerateKey(ECCurve) is declared on ECAlgorithm; the receiver says ECDSA or ECDH.
        var receiverType = context.Operation is IInvocationOperation { Instance.Type: { } instanceType } ? instanceType : target?.ContainingType;
        if (target is null || receiverType is not INamedTypeSymbol type || arguments.IsDefaultOrEmpty)
        {
            return;
        }

        var algorithm = KeySizeAssignment.DerivesFrom(type, EcDsaType) ? "ECDSA"
            : KeySizeAssignment.DerivesFrom(type, EcdhType) ? "ECDH"
            : System.Array.IndexOf(BouncyCastleLookups, type.ToDisplayString()) >= 0 && target.Name == "GetByName" ? "ECDSA"
            : null;
        if (algorithm is null)
        {
            return;
        }

        foreach (var argument in arguments)
        {
            var curve = CurveOf(argument.Value);
            if (curve is not null)
            {
                Report(context, algorithm, curve, argument.Value.Syntax);
                return;
            }
        }
    }

    private static void AnalyzeCurveAssignment(OperationAnalysisContext context)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (assignment.Target is IFieldReferenceOperation { Field: { Name: "Curve", ContainingType: { } owner } }
            && owner.ToDisplayString() == EcParametersType
            && ConstantValues.CurveNameOf(assignment.Value) is { } curve)
        {
            Report(context, "ECDSA", curve, assignment.Value.Syntax);
        }
    }

    // A string argument is a Bouncy Castle curve name; anything else is an ECCurve expression.
    private static string? CurveOf(IOperation value) =>
        ConstantValues.StringOf(value) is { } name ? ConstantValues.CurveNameOfString(name) : ConstantValues.CurveNameOf(value);

    private static void Report(OperationAnalysisContext context, string algorithm, string curve, SyntaxNode location)
    {
        var use = new AlgorithmUse(algorithm, Curve: curve);
        var finding = FindingLookup.For(use, Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, location.GetLocation(), finding, use, finding.Message));
        }
    }
}
