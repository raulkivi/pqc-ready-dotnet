using Microsoft.CodeAnalysis;

namespace PqcReady.Tool.Analysis;

/// <summary>The one place that names the languages the analyzers cover.</summary>
public static class SupportedLanguages
{
    public static bool IsSupported(string language) => language is LanguageNames.CSharp or LanguageNames.VisualBasic;
}
