using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Analyzers.Catalog;
using PqcReady.Core;

namespace PqcReady.Analyzers.Rules;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class LegacyTlsProtocolAnalyzer : DiagnosticAnalyzer
{
    private const string SslProtocols = "System.Security.Authentication.SslProtocols";
    private const string SecurityProtocolType = "System.Net.SecurityProtocolType";
    private const string DefaultNote = " [SslProtocols.Default: the OS picks the version, which can include TLS 1.2]";

    /// <summary>
    /// Protocol enum fields below TLS 1.3. <c>Version</c> is what the classifier compares; the SSL rows use "1.0"
    /// because the classifier orders versions numerically and "3.0" would rank above TLS 1.3. <c>Label</c> is the
    /// name shown to the user.
    /// </summary>
    private static readonly (string Type, string Field, string Version, string Label, string Note)[] Fields =
    {
        (SslProtocols, "Ssl2", "1.0", "SSL 2.0", ""),
        (SslProtocols, "Ssl3", "1.0", "SSL 3.0", ""),
        (SslProtocols, "Tls", "1.0", "TLS 1.0", ""),
        (SslProtocols, "Tls11", "1.1", "TLS 1.1", ""),
        (SslProtocols, "Tls12", "1.2", "TLS 1.2", ""),
        (SslProtocols, "Default", "1.2", "TLS 1.2", DefaultNote),
        (SecurityProtocolType, "Ssl3", "1.0", "SSL 3.0", ""),
        (SecurityProtocolType, "Tls", "1.0", "TLS 1.0", ""),
        (SecurityProtocolType, "Tls11", "1.1", "TLS 1.1", ""),
        (SecurityProtocolType, "Tls12", "1.2", "TLS 1.2", ""),
    };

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
        context.RegisterOperationAction(Analyze, OperationKind.FieldReference);
    }

    private static void Analyze(OperationAnalysisContext context)
    {
        var field = ((IFieldReferenceOperation)context.Operation).Field;
        if (field.ContainingType is not { } type)
        {
            return;
        }

        var typeName = type.ToDisplayString();
        foreach (var (candidateType, name, version, label, note) in Fields)
        {
            if (typeName != candidateType || field.Name != name)
            {
                continue;
            }

            var finding = Classifier.Classify(new AlgorithmUse("TLS", ProtocolVersion: version))
                .FirstOrDefault(f => f.RuleId == Rule.Id);
            if (finding is not null)
            {
                var text = finding.Message.Replace("TLS " + version, label) + note;
                // The reported use keeps the real SSL label; the classifier only needed the numeric stand-in.
                var reported = new AlgorithmUse("TLS", ProtocolVersion: label.StartsWith("SSL", StringComparison.Ordinal) ? label : version);
                context.ReportDiagnostic(DiagnosticFactory.Create(Rule, context.Operation.Syntax.GetLocation(), finding, reported, text));
            }

            return;
        }
    }
}
