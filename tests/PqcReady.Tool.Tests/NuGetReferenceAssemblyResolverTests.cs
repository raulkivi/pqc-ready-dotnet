using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using PqcReady.Tool.Analysis;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class NuGetReferenceAssemblyResolverTests : IDisposable
{
    private const string ZipAssemblyFolder = "build/.NETFramework/v4.8";
    private static readonly string PackageFolder = Path.Combine("microsoft.netframework.referenceassemblies.net48", "1.0.3");
    private static readonly string AssemblyFolder = Path.Combine("build", ".NETFramework", "v4.8");

    private readonly TempDirectory temp = new();
    private readonly RecordingHandler handler = new();

    public void Dispose()
    {
        handler.Dispose();
        temp.Dispose();
    }

    private string GlobalPackages => Path.Combine(temp.Path, "global");

    private string Cache => Path.Combine(temp.Path, "cache");

    private string ProgramFiles => Path.Combine(temp.Path, "programfiles");

    // The pinned hash is the test package's own unless a test pins another; built after the test sets the content.
    private NuGetReferenceAssemblyResolver Resolver(HttpClient http, string? programFiles = null, string? cache = "", IReadOnlyDictionary<string, string>? hashes = null, long maxBytes = 1024 * 1024) =>
        new(GlobalPackages, programFiles ?? ProgramFiles, cache == string.Empty ? Cache : cache, new VerifiedPackageDownload(http, hashes ?? Pin(handler.Content), maxBytes));

    private static Dictionary<string, string> Pin(byte[] package) => new() { ["net48"] = Convert.ToBase64String(SHA512.HashData(package)) };

    private static string TargetingPack(string root)
    {
        var folder = Path.Combine(root, "Reference Assemblies", "Microsoft", "Framework", ".NETFramework", "v4.8");
        Directory.CreateDirectory(Path.Combine(folder, "Facades"));
        File.WriteAllText(Path.Combine(folder, "mscorlib.dll"), string.Empty);
        return folder;
    }

    private string Pack(string root)
    {
        var folder = Path.Combine(root, PackageFolder, AssemblyFolder);
        Directory.CreateDirectory(Path.Combine(folder, "Facades"));
        File.WriteAllText(Path.Combine(folder, "mscorlib.dll"), string.Empty);
        return folder;
    }

    [Fact]
    public void Names_the_package_and_folder_of_every_supported_framework()
    {
        Assert.Equal(["net462", "net472", "net48", "net481"], NetFrameworkTarget.All.Select(t => t.Moniker));
        var net481 = NetFrameworkTarget.Find("net481");
        Assert.Equal("Microsoft.NETFramework.ReferenceAssemblies.net481", net481.PackageId);
        Assert.Equal("v4.8.1", net481.FolderName);
        Assert.Equal("1.0.3", NetFrameworkTarget.PackageVersion);
        Assert.Equal("net48", NetFrameworkTarget.Default.Moniker);
    }

    [Fact]
    public void The_default_folders_are_absolute()
    {
        Assert.True(Path.IsPathFullyQualified(NuGetReferenceAssemblyResolver.DefaultGlobalPackagesFolder()));
        var cache = NuGetReferenceAssemblyResolver.DefaultCacheFolder();
        Assert.NotNull(cache);
        Assert.True(Path.IsPathFullyQualified(cache));
        Assert.EndsWith(Path.Combine("pqc-ready", "reference-assemblies"), cache, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Resolves_from_the_global_packages_folder_first()
    {
        var global = Pack(GlobalPackages);
        Pack(Cache);
        using var http = new HttpClient(handler);

        var folder = await Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken);

        Assert.Equal(global, folder);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Resolves_from_the_installed_targeting_pack_before_the_tool_cache()
    {
        var installed = TargetingPack(ProgramFiles);
        Pack(Cache);
        using var http = new HttpClient(handler);

        var folder = await Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken);

        Assert.Equal(installed, folder);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task The_global_packages_folder_wins_over_the_installed_targeting_pack()
    {
        var global = Pack(GlobalPackages);
        TargetingPack(ProgramFiles);
        using var http = new HttpClient(handler);

        Assert.Equal(global, await Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task An_empty_program_files_folder_skips_the_targeting_pack_step()
    {
        var cached = Pack(Cache);
        using var http = new HttpClient(handler);

        Assert.Equal(cached, await Resolver(http, programFiles: string.Empty).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Resolves_from_the_tool_cache_when_the_global_packages_folder_has_no_package()
    {
        var cached = Pack(Cache);
        using var http = new HttpClient(handler);

        var folder = await Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken);

        Assert.Equal(cached, folder);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Downloads_the_package_into_the_tool_cache_when_neither_folder_has_it()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll", $"{ZipAssemblyFolder}/Facades/netstandard.dll");
        using var http = new HttpClient(handler);

        var folder = await Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken);

        Assert.Equal(
            "https://api.nuget.org/v3-flatcontainer/microsoft.netframework.referenceassemblies.net48/1.0.3/microsoft.netframework.referenceassemblies.net48.1.0.3.nupkg",
            Assert.Single(handler.Requests).ToString());
        Assert.Equal(Path.Combine(Cache, PackageFolder, AssemblyFolder), folder);
        Assert.True(File.Exists(Path.Combine(folder, "mscorlib.dll")));
        Assert.True(File.Exists(Path.Combine(folder, "Facades", "netstandard.dll")));
    }

    [Fact]
    public async Task A_failed_download_leaves_no_partial_cache_entry()
    {
        handler.Status = HttpStatusCode.NotFound;
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<HttpRequestException>(() => Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.False(Directory.Exists(Path.Combine(Cache, PackageFolder)));
    }

    [Fact]
    public async Task A_package_without_the_framework_folder_is_an_invalid_download()
    {
        handler.Content = Nupkg("readme.txt");
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<InvalidDataException>(() => Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Pins_the_nuget_org_sha512_of_every_supported_framework_package()
    {
        Assert.Equal(NetFrameworkTarget.All.Select(t => t.Moniker).Order(StringComparer.Ordinal), ReferenceAssemblyPackageHashes.Sha512.Keys.Order(StringComparer.Ordinal));
        Assert.All(ReferenceAssemblyPackageHashes.Sha512.Values, hash => Assert.Equal(64, Convert.FromBase64String(hash).Length));
        Assert.Equal("XWKgyeNadNcTQaIVvQB8BrdCNrEar6fo/de1OdQRZ9HFy0jcBSaM8IV5q64ZampsSnC8AlTsACaGZUuoFw41RA==", ReferenceAssemblyPackageHashes.Sha512["net48"]);
    }

    [Fact]
    public async Task A_download_whose_hash_differs_from_the_pinned_one_is_not_extracted()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll");
        using var http = new HttpClient(handler);
        var other = Pin(Nupkg($"{ZipAssemblyFolder}/other.dll"));

        var exception = await Assert.ThrowsAsync<InvalidDataException>(() => Resolver(http, hashes: other).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.Contains("SHA-512", exception.Message, StringComparison.Ordinal);
        Assert.False(Directory.Exists(Cache));
    }

    [Fact]
    public async Task A_framework_without_a_pinned_hash_is_not_downloaded()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll");
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<InvalidDataException>(() => Resolver(http, hashes: new Dictionary<string, string>()).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task A_download_exactly_at_the_size_cap_is_accepted()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll");
        using var http = new HttpClient(handler);

        var folder = await Resolver(http, maxBytes: handler.Content.Length).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken);

        Assert.True(File.Exists(Path.Combine(folder, "mscorlib.dll")));
    }

    [Fact]
    public async Task A_download_one_byte_over_the_size_cap_is_rejected()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll");
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<InvalidDataException>(() => Resolver(http, maxBytes: handler.Content.Length - 1).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.False(Directory.Exists(Cache));
    }

    [Fact]
    public async Task An_endless_download_without_a_length_stops_at_the_size_cap()
    {
        using var endless = new EndlessStream();
        handler.Factory = () => new StreamContent(endless);
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<InvalidDataException>(() => Resolver(http, maxBytes: 1024 * 1024).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.InRange(endless.BytesRead, 1024 * 1024, 2 * 1024 * 1024);
    }

    [Fact]
    public async Task A_download_that_declares_a_length_over_the_cap_is_rejected()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll");
        handler.DeclaredLength = 1L << 40;
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<InvalidDataException>(() => Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void The_default_download_cap_leaves_headroom_over_the_largest_package() =>
        Assert.InRange(VerifiedPackageDownload.DefaultMaxBytes, 2 * 21_000_000L, 128L * 1024 * 1024);

    [Fact]
    public async Task Without_a_cache_folder_a_missing_package_is_not_available_and_nothing_is_downloaded()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll");
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<IOException>(() => Resolver(http, cache: null).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Without_a_cache_folder_an_installed_package_still_resolves()
    {
        var global = Pack(GlobalPackages);
        using var http = new HttpClient(handler);

        Assert.Equal(global, await Resolver(http, cache: null).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void The_cache_lives_under_the_per_user_data_folder_and_never_in_the_temp_directory()
    {
        Assert.Equal(Path.Combine(temp.Path, "pqc-ready", "reference-assemblies"), NuGetReferenceAssemblyResolver.CacheFolderUnder(temp.Path));
        Assert.Null(NuGetReferenceAssemblyResolver.CacheFolderUnder(string.Empty));
    }

    [Fact]
    public async Task A_package_entry_that_escapes_the_cache_folder_is_not_extracted()
    {
        handler.Content = Nupkg($"{ZipAssemblyFolder}/mscorlib.dll", "../../../escaped.dll");
        using var http = new HttpClient(handler);

        await Assert.ThrowsAsync<IOException>(() => Resolver(http).ResolveAsync(NetFrameworkTarget.Default, TestContext.Current.CancellationToken));

        Assert.Empty(Directory.GetFiles(temp.Path, "escaped.dll", SearchOption.AllDirectories));
        Assert.False(Directory.Exists(Path.Combine(Cache, PackageFolder)));
    }

    [Fact]
    public void Lists_the_assemblies_and_their_facades()
    {
        var folder = Pack(GlobalPackages);
        File.WriteAllText(Path.Combine(folder, "Facades", "netstandard.dll"), string.Empty);
        File.WriteAllText(Path.Combine(folder, "mscorlib.xml"), string.Empty);

        Assert.Equal(
            [Path.Combine(folder, "mscorlib.dll"), Path.Combine(folder, "Facades", "netstandard.dll")],
            ReferenceAssemblyFolder.Assemblies(folder));
    }

    private static byte[] Nupkg(params string[] entries)
    {
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var entry in entries)
            {
                using var writer = new StreamWriter(zip.CreateEntry(entry).Open());
                writer.Write("not a real assembly");
            }
        }

        return stream.ToArray();
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        public byte[] Content { get; set; } = [];

        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

        public Func<HttpContent>? Factory { get; set; }

        public long? DeclaredLength { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!);
            var content = Factory?.Invoke() ?? new ByteArrayContent(Content);
            if (DeclaredLength is { } length)
            {
                content.Headers.ContentLength = length;
            }

            return Task.FromResult(new HttpResponseMessage(Status) { Content = content });
        }
    }

    /// <summary>A body that never ends and has no length, as a hostile server could send.</summary>
    private sealed class EndlessStream : Stream
    {
        public long BytesRead { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            Array.Clear(buffer, offset, count);
            BytesRead += count;
            return count;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
