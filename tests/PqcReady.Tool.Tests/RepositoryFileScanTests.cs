using System.Security.Cryptography;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class RepositoryFileScanTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Fact]
    public void Scans_only_under_the_files_root_and_keeps_paths_relative_to_the_repository_root()
    {
        using var key = RSA.Create(2048);
        File.WriteAllText(temp.File("app/keys/app.pem"), key.ExportSubjectPublicKeyInfoPem());
        File.WriteAllText(temp.File("other/keys/other.pem"), key.ExportSubjectPublicKeyInfoPem());

        var result = new RepositoryFileScan(new FileFindingFactory(new Dictionary<string, FindingSeverity>()))
            .Scan(Path.Combine(temp.Path, "app"), temp.Path);

        Assert.Equal(["app/keys/app.pem"], result.Keys.Select(k => k.Location.Path));
        Assert.All(result.Findings, f => Assert.Equal("app/keys/app.pem", f.Location.Path));
    }
}
