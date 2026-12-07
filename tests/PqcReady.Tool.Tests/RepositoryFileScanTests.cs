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

    private FileScanResult ScanTemp() =>
        new RepositoryFileScan(new FileFindingFactory(new Dictionary<string, FindingSeverity>())).Scan(temp.Path, temp.Path);

    [Fact]
    public void Picks_up_web_and_app_config_and_ignores_other_xml()
    {
        const string xml = "<configuration><system.web><machineKey validation=\"SHA1\" /></system.web></configuration>";
        File.WriteAllText(temp.File("site/Web.config"), xml);
        File.WriteAllText(temp.File("tool/app.config"), xml);
        File.WriteAllText(temp.File("tool/Tool.exe.config"), xml);
        File.WriteAllText(temp.File("tool/data.xml"), xml);
        File.WriteAllText(temp.File("site/web.Release.config"), xml);

        var result = ScanTemp();

        Assert.Equal(
            ["site/Web.config:1", "tool/Tool.exe.config:1", "tool/app.config:1"],
            result.Findings.Select(f => f.Location.ToString()).Order(StringComparer.Ordinal));
        Assert.All(result.Findings, f => Assert.Equal(FindingOrigin.Config, f.Origin));
        Assert.Empty(result.Warnings);
    }

    [Fact]
    public void Malformed_config_is_a_warning_with_the_relative_path_and_no_findings()
    {
        File.WriteAllText(temp.File("site/web.config"), "<configuration><oops>");

        var result = ScanTemp();

        Assert.Empty(result.Findings);
        var warning = Assert.Single(result.Warnings);
        Assert.StartsWith("site/web.config: not well-formed XML", warning, StringComparison.Ordinal);
        Assert.DoesNotContain(temp.Path, warning, StringComparison.Ordinal);
    }

    [Fact]
    public void A_candidate_file_over_the_size_cap_is_reported_as_unreadable_and_too_large()
    {
        using (var file = File.Create(temp.File("certs/huge.pem")))
        {
            file.SetLength(CandidateFile.MaxBytes + 1);
        }

        var result = ScanTemp();

        var record = Assert.Single(result.Certificates);
        Assert.Equal("certs/huge.pem", record.Location.Path);
        Assert.Equal("unreadable: larger than 8 MiB", record.Problem);
        Assert.StartsWith(CertificateFileScanner.Unreadable, record.Problem, StringComparison.Ordinal);
        Assert.Empty(result.Keys);
    }

    [Fact]
    public void The_size_cap_is_eight_mebibytes() =>
        Assert.Equal(8L * 1024 * 1024, CandidateFile.MaxBytes);
}
