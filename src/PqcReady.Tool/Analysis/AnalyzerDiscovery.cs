using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using PqcReady.Analyzers;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Analysis;

/// <summary>Finds the analyzers by reflection so a new rule class needs no change here.</summary>
public static class AnalyzerDiscovery
{
    public static ImmutableArray<DiagnosticAnalyzer> FromPqcReadyAnalyzers() => FromAssembly(typeof(DiagnosticIds).Assembly);

    public static ImmutableArray<DiagnosticAnalyzer> FromAssembly(Assembly assembly) =>
        assembly.GetTypes()
            .Where(type => !type.IsAbstract
                && typeof(DiagnosticAnalyzer).IsAssignableFrom(type)
                && type.GetCustomAttributes<DiagnosticAnalyzerAttribute>().Any(a => a.Languages.Contains(LanguageNames.CSharp)))
            .OrderBy(type => type.FullName, StringComparer.Ordinal)
            .Select(type => (DiagnosticAnalyzer)Activator.CreateInstance(type)!)
            .ToImmutableArray();

    /// <summary>Default severity per rule id, so file findings use the same severities as the analyzers.</summary>
    public static IReadOnlyDictionary<string, FindingSeverity> DefaultSeverities(IEnumerable<DiagnosticAnalyzer> analyzers)
    {
        var severities = new Dictionary<string, FindingSeverity>(StringComparer.Ordinal);
        foreach (var descriptor in analyzers.SelectMany(a => a.SupportedDiagnostics))
        {
            severities[descriptor.Id] = SeverityMapping.From(descriptor.DefaultSeverity);
        }

        return severities;
    }

    /// <summary>Descriptor title per rule id, so reports name a rule the way the IDE does.</summary>
    public static IReadOnlyDictionary<string, string> RuleTitles(IEnumerable<DiagnosticAnalyzer> analyzers)
    {
        var titles = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var descriptor in analyzers.SelectMany(a => a.SupportedDiagnostics))
        {
            titles[descriptor.Id] = descriptor.Title.ToString(CultureInfo.InvariantCulture);
        }

        return titles;
    }
}
