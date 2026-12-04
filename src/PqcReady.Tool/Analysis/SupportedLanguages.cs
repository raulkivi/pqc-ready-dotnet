using Microsoft.CodeAnalysis;

namespace PqcReady.Tool.Analysis;

/// <summary>The Roslyn languages the analyzers register for; the one place to extend when another is covered.</summary>
internal static class SupportedLanguages
{
    internal static bool Includes(string language) =>
        language is LanguageNames.CSharp or LanguageNames.VisualBasic;
}
