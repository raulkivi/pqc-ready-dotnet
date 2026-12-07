using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

public sealed class RepositoryFileWalkerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Fact]
    public void Lists_key_certificate_and_config_files_outside_build_and_dependency_folders()
    {
        foreach (var file in new[]
        {
            "certs/a.pem", "certs/b.crt", "c.cer", "d.der", "e.pfx", "f.p12", "keys/g.key", "keys/h.pub", "notes.txt", "web.config", "App/app.config", "x.exe.config", "y.dll.config", "other.xml",
            "bin/x.pem", "src/obj/y.pem", ".git/z.pem", "web/node_modules/w.pem",
        })
        {
            File.WriteAllText(temp.File(file), string.Empty);
        }

        var found = RepositoryFileWalker.Enumerate(temp.Path)
            .Select(f => Path.GetRelativePath(temp.Path, f).Replace('\\', '/'))
            .Order(StringComparer.Ordinal);

        Assert.Equal(["App/app.config", "c.cer", "certs/a.pem", "certs/b.crt", "d.der", "e.pfx", "f.p12", "keys/g.key", "keys/h.pub", "web.config", "x.exe.config", "y.dll.config"], found);
    }

    [Fact]
    public void A_symbolic_link_to_a_file_or_directory_is_skipped_and_counted_and_a_cycle_ends()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links need a privilege on Windows.");
        File.WriteAllText(temp.File("real/a.pem"), string.Empty);
        File.CreateSymbolicLink(temp.File("link.pem"), temp.File("real/a.pem"));
        Directory.CreateSymbolicLink(temp.File("linkdir"), temp.File("real"));
        Directory.CreateSymbolicLink(temp.File("real/loop"), temp.Path);
        var skipped = new SkippedLinks();

        var found = RepositoryFileWalker.Enumerate(temp.Path, skipped).Select(f => Path.GetRelativePath(temp.Path, f)).ToList();

        Assert.Equal([Path.Combine("real", "a.pem")], found);
        Assert.Equal(3, skipped.Count);
    }

    // The same as a directory deleted between being listed and being read.
    [Fact]
    public void A_directory_that_no_longer_exists_gives_nothing()
    {
        var missing = Path.Combine(temp.Path, "gone");

        Assert.Empty(RepositoryFileWalker.Enumerate(missing));
        Assert.Empty(RepositoryFileWalker.EnumerateAll(missing));
    }

    [Fact]
    public void A_filter_and_every_file_walk_differ_only_in_what_they_include_and_skip()
    {
        foreach (var file in new[] { "a.csproj", "b.txt", "bin/c.csproj", "src/d.csproj", "src/obj/e.txt" })
        {
            File.WriteAllText(temp.File(file), string.Empty);
        }

        string Relative(string f) => Path.GetRelativePath(temp.Path, f).Replace('\\', '/');

        Assert.Equal(["a.csproj", "src/d.csproj"], RepositoryFileWalker.Enumerate(temp.Path, f => f.EndsWith(".csproj", StringComparison.Ordinal)).Select(Relative));
        Assert.Equal(["a.csproj", "b.txt", "bin/c.csproj", "src/d.csproj", "src/obj/e.txt"], RepositoryFileWalker.EnumerateAll(temp.Path).Select(Relative).Order(StringComparer.Ordinal));
    }
}
