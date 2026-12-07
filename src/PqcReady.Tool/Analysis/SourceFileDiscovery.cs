using Microsoft.CodeAnalysis;

namespace PqcReady.Tool.Analysis;

/// <summary>A C# or Visual Basic file found under a scanned directory. An unreadable one (permissions, a lock) cannot be compiled.</summary>
public sealed record SourceFile(string Path, string Language, bool IsGenerated, bool IsUnreadable = false);

/// <summary>
/// Lists the C# and Visual Basic files under a directory, skipping build output, IDE state and dependency folders,
/// since none of them is code the team writes.
/// </summary>
public static class SourceFileDiscovery
{
    private static readonly HashSet<string> ExcludedDirectories =
        new(["bin", "obj", ".git", ".vs", "node_modules", "packages"], StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, string> Languages = new(StringComparer.OrdinalIgnoreCase)
    {
        [".cs"] = LanguageNames.CSharp,
        [".vb"] = LanguageNames.VisualBasic,
    };

    public static IReadOnlyList<SourceFile> Find(string root)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var files = new List<SourceFile>();
        var pending = new Stack<string>([root]);
        while (pending.Count > 0)
        {
            var directory = pending.Pop();
            foreach (var file in Directory.EnumerateFiles(directory, "*", options))
            {
                if (Languages.TryGetValue(Path.GetExtension(file), out var language))
                {
                    files.Add(Describe(file, language));
                }
            }

            foreach (var child in Directory.EnumerateDirectories(directory, "*", options))
            {
                if (!ExcludedDirectories.Contains(Path.GetFileName(child)))
                {
                    pending.Push(child);
                }
            }
        }

        return files.OrderBy(f => f.Path, StringComparer.Ordinal).ToList();
    }

    private static SourceFile Describe(string file, string language)
    {
        try
        {
            // The open also catches a file whose name marks it generated, which the header check never reads.
            using (File.OpenRead(file))
            {
            }

            return new SourceFile(file, language, GeneratedCode.IsGenerated(file));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return new SourceFile(file, language, IsGenerated: false, IsUnreadable: true);
        }
    }
}
