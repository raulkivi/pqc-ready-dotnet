using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class HashStrengthAnalyzer : DiagnosticAnalyzer
{
    private const string CertificateRequestType = "System.Security.Cryptography.X509Certificates.CertificateRequest";

    // Signature methods only: other HashAlgorithmName consumers (HMAC, PBKDF2) are not what the rule's wording covers.
    private static readonly string[] SignatureMethods = { "SignData", "SignHash", "VerifyData", "VerifyHash" };

    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC011,
        title: "Hash below SHA-384",
        messageFormat: "{0}",
        category: "PqcReady.NotCnsa2",
        defaultSeverity: DiagnosticSeverity.Hidden,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC011.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(AnalyzeDirectUse, OperationKind.Invocation, OperationKind.ObjectCreation);
        context.RegisterOperationAction(AnalyzeHashName, OperationKind.PropertyReference);
    }

    private static void AnalyzeDirectUse(OperationAnalysisContext context)
    {
        var target = OperationMethods.TargetOf(context.Operation);
        var isFactory = target is IMethodSymbol { IsStatic: true } or IMethodSymbol { MethodKind: MethodKind.Constructor };
        if (target is not { ContainingType: { } type } || !isFactory)
        {
            return;
        }

        if (ConstantValues.HashOfType(type) is { } hash)
        {
            Report(context, hash.Algorithm, hash.Bits, context.Operation.Syntax);
        }
    }

    private static void AnalyzeHashName(OperationAnalysisContext context)
    {
        var reference = (IPropertyReferenceOperation)context.Operation;
        if (ConstantValues.HashOf(reference) is not { } hash
            || reference.Parent is not IArgumentOperation { Parent: { } consumer })
        {
            return;
        }

        if (IsSignatureOrRequest(consumer))
        {
            Report(context, hash.Algorithm, hash.Bits, reference.Syntax);
        }
    }

    private static bool IsSignatureOrRequest(IOperation consumer) => consumer switch
    {
        IObjectCreationOperation { Constructor.ContainingType: { } type } => type.ToDisplayString() == CertificateRequestType,
        IInvocationOperation { TargetMethod: { } method } => System.Array.IndexOf(SignatureMethods, method.Name) >= 0
            && ConstantValues.HashOfType(method.ContainingType) is null
            && IsAsymmetricAlgorithm(method.ContainingType),
        _ => false,
    };

    private static bool IsAsymmetricAlgorithm(INamedTypeSymbol type) =>
        KeySizeAssignment.DerivesFrom(type, "System.Security.Cryptography.AsymmetricAlgorithm");

    private static void Report(OperationAnalysisContext context, string algorithm, int bits, SyntaxNode location)
    {
        var use = new AlgorithmUse(algorithm, HashOutputBits: bits);
        var finding = FindingLookup.For(use, Rule.Id);
        if (finding is not null)
        {
            context.ReportDiagnostic(DiagnosticFactory.Create(Rule, location.GetLocation(), finding, use, finding.Message));
        }
    }
}
