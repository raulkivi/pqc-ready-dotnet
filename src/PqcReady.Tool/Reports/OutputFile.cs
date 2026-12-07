namespace PqcReady.Tool.Reports;

/// <summary>
/// Writes a report file by replacing whatever has its name. The output folder defaults to the working directory,
/// often the scanned repository, so a link committed there under a report's name must never be written through.
/// </summary>
public static class OutputFile
{
    public static string Write(string directory, string name, string content)
    {
        var path = Path.Combine(directory, name);
        // CreateNew fails on any existing entry, links included; the rename then replaces the link itself, not its target.
        var temporary = Path.Combine(directory, $".{name}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
            using (var writer = new StreamWriter(stream))
            {
                writer.Write(content);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }

        return path;
    }
}
