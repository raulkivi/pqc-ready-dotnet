using System.Text.RegularExpressions;

namespace PqcReady.Tool.Model;

/// <summary>Turns file system paths into repository-relative ones; nothing outside the root ever reaches an output.</summary>
public static partial class RepositoryPaths
{
    public const string ExternalPrefix = "<external>/";

    // Pure string checks, so a Windows path is recognized on any host.
    [GeneratedRegex(@"^(?:[A-Za-z]:[\\/]|\\\\)")]
    private static partial Regex WindowsRooted();

    [GeneratedRegex(@"(?<![\w.])(?:[A-Za-z]:\\[^\s'""]+|/[^\s'""]+)")]
    private static partial Regex AbsolutePathToken();

    public static string Relative(string repositoryRoot, string fullPath)
    {
        if (WindowsRooted().IsMatch(fullPath))
        {
            // A pure prefix check relates a Windows root and path on any host; Windows paths compare case-insensitively.
            var root = repositoryRoot.TrimEnd('\\', '/');
            return fullPath.StartsWith(root + '\\', StringComparison.OrdinalIgnoreCase) || fullPath.StartsWith(root + '/', StringComparison.OrdinalIgnoreCase)
                ? fullPath[(root.Length + 1)..].Replace('\\', '/')
                : External(fullPath);
        }

        var relative = Path.GetRelativePath(repositoryRoot, fullPath).Replace('\\', '/');
        return relative == ".." || relative.StartsWith("../", StringComparison.Ordinal) || Path.IsPathRooted(relative)
            ? External(fullPath)
            : relative;
    }

    /// <summary>Rewrites every absolute path inside a free-text message, such as a load failure.</summary>
    public static string Redact(string repositoryRoot, string message) =>
        AbsolutePathToken().Replace(message, match => Relative(repositoryRoot, match.Value.TrimEnd('.', ',', ';', ':')) + match.Value[match.Value.TrimEnd('.', ',', ';', ':').Length..]);

    private static string External(string path) => ExternalPrefix + path[(path.LastIndexOfAny(['/', '\\']) + 1)..];
}
