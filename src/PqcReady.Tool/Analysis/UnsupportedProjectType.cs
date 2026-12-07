using System.Text.RegularExpressions;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// Recognizes MSBuildWorkspace's failure for a project whose file extension has no language (<c>.dcproj</c>, <c>.sqlproj</c>,
/// <c>.vcxproj</c>, ...). Such a project is out of scope, not broken, so it is skipped rather than reported as a load failure.
/// </summary>
public static partial class UnsupportedProjectType
{
    [GeneratedRegex(@"^Cannot open project '(?<path>.+)' because the file extension '[^']*' is not associated with a language", RegexOptions.CultureInvariant)]
    private static partial Regex Message();

    public static bool TryParse(string message, out string projectPath)
    {
        var match = Message().Match(message);
        projectPath = match.Success ? match.Groups["path"].Value : string.Empty;
        return match.Success;
    }
}
