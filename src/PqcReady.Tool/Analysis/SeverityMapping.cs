using Microsoft.CodeAnalysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

public static class SeverityMapping
{
    public static FindingSeverity From(DiagnosticSeverity severity) => severity switch
    {
        DiagnosticSeverity.Error => FindingSeverity.Error,
        DiagnosticSeverity.Warning => FindingSeverity.Warning,
        DiagnosticSeverity.Info => FindingSeverity.Info,
        _ => FindingSeverity.Hidden,
    };
}
