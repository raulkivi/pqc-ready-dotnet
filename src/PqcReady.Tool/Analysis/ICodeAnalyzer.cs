namespace PqcReady.Tool.Analysis;

/// <summary>Loads the code at a path, a solution, project or source directory, and analyzes it.</summary>
public interface ICodeAnalyzer
{
    Task<CodeAnalysisResult> AnalyzeAsync(string path, DiagnosticFindingFactory factory, CancellationToken cancellationToken);
}
