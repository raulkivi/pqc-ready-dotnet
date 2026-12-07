using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public sealed class OutputFileTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Fact]
    public void Writes_a_new_file_and_returns_its_path()
    {
        var path = OutputFile.Write(temp.Path, "report.md", "content");

        Assert.Equal(Path.Combine(temp.Path, "report.md"), path);
        Assert.Equal("content", File.ReadAllText(path));
    }

    [Fact]
    public void Replaces_an_existing_file_and_leaves_no_temporary_file()
    {
        File.WriteAllText(Path.Combine(temp.Path, "report.md"), "old content that is longer");

        OutputFile.Write(temp.Path, "report.md", "new");

        Assert.Equal("new", File.ReadAllText(Path.Combine(temp.Path, "report.md")));
        Assert.Equal(["report.md"], Directory.GetFiles(temp.Path).Select(Path.GetFileName));
    }

    [Fact]
    public void Replaces_a_symbolic_link_instead_of_writing_through_it()
    {
        // Creating a link on Windows needs a privilege or developer mode.
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links need a privilege on Windows.");
        var outside = Path.Combine(temp.Path, "outside");
        Directory.CreateDirectory(outside);
        var target = Path.Combine(outside, "victim.txt");
        File.WriteAllText(target, "keep me");
        var output = Path.Combine(temp.Path, "output");
        Directory.CreateDirectory(output);
        File.CreateSymbolicLink(Path.Combine(output, "pqc-ready.md"), target);

        var path = OutputFile.Write(output, "pqc-ready.md", "report");

        Assert.Equal("keep me", File.ReadAllText(target));
        Assert.Null(new FileInfo(path).LinkTarget);
        Assert.Equal("report", File.ReadAllText(path));
    }
}
