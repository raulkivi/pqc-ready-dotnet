namespace PqcReady.Tool.Model;

/// <summary><paramref name="Path"/> is the full path of the file or directory to read; null means each project's own artifacts under bin/.</summary>
public sealed record SignatureOptions(string? Path);
