using System.Diagnostics;

namespace PqcReady.Tool.Files;

/// <summary>The git work tree root, which output paths are relative to; the start directory outside git.</summary>
public static class RepositoryRootLocator
{
    public static string Locate(string startDirectory)
    {
        try
        {
            var start = new ProcessStartInfo("git")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            foreach (var argument in new[] { "-C", startDirectory, "rev-parse", "--show-toplevel" })
            {
                start.ArgumentList.Add(argument);
            }

            using var git = Process.Start(start);
            if (git is null)
            {
                return startDirectory;
            }

            var output = git.StandardOutput.ReadToEnd().Trim();
            git.WaitForExit();
            return git.ExitCode == 0 && Directory.Exists(output) ? Path.GetFullPath(output) : startDirectory;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // git is not installed.
            return startDirectory;
        }
    }
}
