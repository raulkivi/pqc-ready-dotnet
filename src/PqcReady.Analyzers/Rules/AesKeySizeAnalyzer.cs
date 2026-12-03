using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class AesKeySizeAnalyzer : DiagnosticAnalyzer
{
    private const string AesType = "System.Security.Cryptography.Aes";

    private static readonly string[] AeadTypes =
    {
        "System.Security.Cryptography.AesGcm",
        "System.Security.Cryptography.AesCcm",
    };

    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC013,
        title: "AES key below 256 bits",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa2",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC013.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(AnalyzeAssignment, OperationKind.SimpleAssignment);
        context.RegisterOperationAction(AnalyzeCreation, OperationKind.ObjectCreation);
    }

    private static void AnalyzeAssignment(OperationAnalysisContext context)
    {
        var assignment = (IAssignmentOperation)context.Operation;
        if (KeySizeAssignment.Read(assignment) is { } read && KeySizeAssignment.DerivesFrom(read.Receiver, AesType))
        {
            Report(context, read.Bits, assignment.Syntax);
        }
    }

    private static void AnalyzeCreation(OperationAnalysisContext context)
    {
        var creation = (IObjectCreationOperation)context.Operation;
        if (creation.Constructor?.ContainingType is not { } type || System.Array.IndexOf(AeadTypes, type.ToDisplayString()) < 0)
        {
            return;
        }

        // The key is always the first argument of AesGcm and AesCcm.
        var key = creation.Arguments.IsDefaultOrEmpty ? null : creation.Arguments[0];
        var bytes = key is null ? null : ConstantValues.ByteLengthOf(key.Value);

        // Only real AES sizes: any other length throws at runtime and says nothing about strength.
        if (bytes is 16 or 24 or 32)
        {
            Report(context, bytes.Value * 8, key!.Value.Syntax);
        }
    }

    private static void Report(OperationAnalysisContext context, int bits, SyntaxNode location)
    {
        var use = new AlgorithmUse("AES", KeySizeBits: bits);
        var finding = FindingLookup.For(use, Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, location.GetLocation(), finding, use, finding.Message));
        }
    }
}
