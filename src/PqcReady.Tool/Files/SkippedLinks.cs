namespace PqcReady.Tool.Files;

/// <summary>
/// The links a scan did not follow. It keys on the path so a link that both the file walker and the source discovery
/// meet counts once, and it keeps the walkers free of console access: the scan command reads the count and reports it.
/// </summary>
public sealed class SkippedLinks
{
    private readonly HashSet<string> paths = new(StringComparer.Ordinal);

    public int Count => paths.Count;

    public void Add(string path) => paths.Add(path);
}
