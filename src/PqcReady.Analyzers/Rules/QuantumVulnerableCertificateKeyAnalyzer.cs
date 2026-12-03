using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class QuantumVulnerableCertificateKeyAnalyzer : DiagnosticAnalyzer
{
    private const string RequestType = "System.Security.Cryptography.X509Certificates.CertificateRequest";

    /// <summary>Key base types that stay quantum-vulnerable. Derived types (<c>RSACng</c>) match through <c>BaseType</c>.</summary>
    private static readonly (string MetadataName, string Algorithm)[] KeyTypes =
    {
        ("System.Security.Cryptography.RSA", "RSA"),
        ("System.Security.Cryptography.ECDsa", "ECDSA"),
    };

    internal static readonly DiagnosticDescriptor Rule = new(
        RuleIds.PQC002,
        title: "Certificate request uses a quantum-vulnerable key",
        messageFormat: Messages.QuantumVulnerableCertificateFormat,
        category: "PqcReady.QuantumVulnerable",
        defaultSeverity: DiagnosticSeverity.Warning,
        isEnabledByDefault: true,
        helpLinkUri: "https://github.com/raulkivi/pqc-ready-dotnet/blob/main/docs/rules/PQC002.md");

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => ImmutableArray.Create(Rule);

    public override void Initialize(AnalysisContext context)
    {
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterOperationAction(AnalyzeCreation, OperationKind.ObjectCreation);
        context.RegisterOperationAction(AnalyzeInvocation, OperationKind.Invocation);
    }

    private static void AnalyzeCreation(OperationAnalysisContext context)
    {
        var creation = (IObjectCreationOperation)context.Operation;
        var keyFinding = KeyFindingOf(context.Compilation, creation);
        if (keyFinding is not null)
        {
            Report(context, keyFinding.Value);
        }
    }

    private static void AnalyzeInvocation(OperationAnalysisContext context)
    {
        var invocation = (IInvocationOperation)context.Operation;
        if (invocation.TargetMethod is not { Name: "CreateSelfSigned" } method
            || method.ContainingType.ToDisplayString() != RequestType)
        {
            return;
        }

        // Only a request whose creation is visible in the same method; a parameter or field has no known key.
        var creation = RequestCreationOf(invocation.Instance, context.Operation.SemanticModel);
        var keyFinding = creation is null ? null : KeyFindingOf(context.Compilation, creation);
        if (keyFinding is not null)
        {
            Report(context, keyFinding.Value);
        }
    }

    private static IObjectCreationOperation? RequestCreationOf(IOperation? receiver, SemanticModel? model)
    {
        receiver = Unwrap(receiver);
        if (receiver is IObjectCreationOperation direct)
        {
            return direct;
        }

        if (receiver is ILocalReferenceOperation { Local: var local } && model is not null)
        {
            foreach (var reference in local.DeclaringSyntaxReferences)
            {
                if (reference.GetSyntax() is VariableDeclaratorSyntax { Initializer.Value: var value }
                    && Unwrap(model.GetOperation(value)) is IObjectCreationOperation creation)
                {
                    return creation;
                }
            }
        }

        return null;
    }

    private static IOperation? Unwrap(IOperation? operation)
    {
        while (operation is IConversionOperation conversion)
        {
            operation = conversion.Operand;
        }

        return operation;
    }

    private static (Finding Finding, AlgorithmUse Use)? KeyFindingOf(Compilation compilation, IObjectCreationOperation creation)
    {
        var requestType = compilation.GetTypeByMetadataName(RequestType);
        if (requestType is null || !SymbolEqualityComparer.Default.Equals(creation.Constructor?.ContainingType, requestType))
        {
            return null;
        }

        foreach (var argument in creation.Arguments)
        {
            for (var type = Unwrap(argument.Value)?.Type ?? argument.Parameter?.Type; type is not null; type = type.BaseType)
            {
                foreach (var (metadataName, algorithm) in KeyTypes)
                {
                    if (type.ToDisplayString() == metadataName)
                    {
                        return FindingFor(algorithm) is { } finding ? (finding, KeyParameters.OfKey(algorithm, argument.Value)) : null;
                    }
                }
            }
        }

        return null;
    }

    // Names come from the classifier so the text matches PQC001 for the same algorithm.
    private static Finding? FindingFor(string algorithm) =>
        Classifier.Classify(new AlgorithmUse(algorithm)).FirstOrDefault(f => f.RuleId == RuleIds.PQC001);

    private static void Report(OperationAnalysisContext context, (Finding Finding, AlgorithmUse Use) key) =>
        context.ReportDiagnostic(DiagnosticFactory.Create(
            Rule, context.Operation.Syntax.GetLocation(), key.Finding, key.Use, key.Finding.Algorithm));
}
