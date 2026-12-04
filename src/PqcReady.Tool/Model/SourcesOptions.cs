namespace PqcReady.Tool.Model;

/// <summary>
/// How to compile a directory of sources without its project files. <paramref name="References"/> are .dll files or
/// directories whose .dll files are added, for the third-party libraries a packages/ folder holds.
/// </summary>
public sealed record SourcesOptions(NetFrameworkTarget Framework, IReadOnlyList<string> References);
