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
}
