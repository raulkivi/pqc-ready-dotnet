using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

public sealed class RepositoryFileWalkerTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Fact]
    public void Lists_key_and_certificate_files_outside_build_and_dependency_folders()
    {
        foreach (var file in new[]
        {
            "certs/a.pem", "certs/b.crt", "c.cer", "d.der", "e.pfx", "f.p12", "keys/g.key", "keys/h.pub", "notes.txt",
            "bin/x.pem", "src/obj/y.pem", ".git/z.pem", "web/node_modules/w.pem",
        })
        {
            File.WriteAllText(temp.File(file), string.Empty);
        }

        var found = RepositoryFileWalker.Enumerate(temp.Path)
            .Select(f => Path.GetRelativePath(temp.Path, f).Replace('\\', '/'))
            .Order(StringComparer.Ordinal);

        Assert.Equal(["c.cer", "certs/a.pem", "certs/b.crt", "d.der", "e.pfx", "f.p12", "keys/g.key", "keys/h.pub"], found);
    }
}
