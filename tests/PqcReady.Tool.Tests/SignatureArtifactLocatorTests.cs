using System.Runtime.Versioning;
using PqcReady.Tool.Files;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class SignatureArtifactLocatorTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    private string Touch(string relative, string content = "")
    {
        var path = temp.File(relative);
        File.WriteAllText(path, content);
        return path;
    }

    private IReadOnlyList<string> Discover() =>
        [.. SignatureArtifactLocator.Locate(new SignatureOptions(null), temp.Path)];

    private IReadOnlyList<string> Relative(IEnumerable<string> paths) =>
        [.. paths.Select(p => Path.GetRelativePath(temp.Path, p).Replace('\\', '/'))];

    [Fact]
    public void A_signable_file_path_gives_that_file()
    {
        var dll = Touch("a.dll");

        Assert.Equal([dll], SignatureArtifactLocator.Locate(new SignatureOptions(dll), temp.Path));
    }

    [Fact]
    public void A_file_that_cannot_carry_a_signature_gives_nothing()
    {
        var text = Touch("a.txt");

        Assert.Empty(SignatureArtifactLocator.Locate(new SignatureOptions(text), temp.Path));
    }

    [Fact]
    public void A_directory_gives_every_signable_file_under_it_including_bin_and_sorted()
    {
        Touch("b.EXE");
        Touch("a.dll");
        Touch("c.nupkg");
        Touch("d.snupkg");
        Touch("e.pdb");
        Touch("sub/bin/f.dll");

        var found = SignatureArtifactLocator.Locate(new SignatureOptions(temp.Path), temp.Path);

        Assert.Equal(["a.dll", "b.EXE", "c.nupkg", "sub/bin/f.dll"], Relative(found));
    }

    [Fact]
    public void Discovery_takes_the_projects_own_assembly_and_every_package_under_bin()
    {
        Touch("App/App.csproj", "<Project><PropertyGroup><AssemblyName>My.App</AssemblyName></PropertyGroup></Project>");
        Touch("App/bin/Release/net10.0/My.App.dll");
        Touch("App/bin/Release/net10.0/Newtonsoft.Json.dll");
        Touch("App/bin/Release/My.App.1.0.0.nupkg");
        Touch("App/bin/Release/My.App.1.0.0.snupkg");

        Assert.Equal(["App/bin/Release/My.App.1.0.0.nupkg", "App/bin/Release/net10.0/My.App.dll"], Relative(Discover()));
    }

    [Fact]
    public void Discovery_matches_the_assembly_name_case_insensitively_and_takes_an_exe()
    {
        Touch("App/App.csproj", "<Project><PropertyGroup><AssemblyName>my.app</AssemblyName></PropertyGroup></Project>");
        Touch("App/bin/My.App.EXE");

        Assert.Equal(["App/bin/My.App.EXE"], Relative(Discover()));
    }

    [Fact]
    public void A_project_without_an_assembly_name_uses_its_file_name()
    {
        Touch("Lib/Lib.vbproj", "<Project />");
        Touch("Lib/bin/Lib.dll");
        Touch("Lib/bin/Other.dll");

        Assert.Equal(["Lib/bin/Lib.dll"], Relative(Discover()));
    }

    [Theory]
    [InlineData("<Project><PropertyGroup><AssemblyName>$(Foo)</AssemblyName></PropertyGroup></Project>")]
    [InlineData("<Project><PropertyGroup><AssemblyName>  </AssemblyName></PropertyGroup></Project>")]
    [InlineData("<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\"><PropertyGroup><AssemblyName>$(Foo)</AssemblyName></PropertyGroup></Project>")]
    [InlineData("this is not xml")]
    public void An_unusable_assembly_name_falls_back_to_the_file_name(string project)
    {
        Touch("App/App.csproj", project);
        Touch("App/bin/App.dll");
        Touch("App/bin/Foo.dll");

        Assert.Equal(["App/bin/App.dll"], Relative(Discover()));
    }

    [Fact]
    public void A_namespaced_project_file_still_yields_its_assembly_name()
    {
        Touch("App/App.csproj", "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\"><PropertyGroup><AssemblyName>Ns.App</AssemblyName></PropertyGroup></Project>");
        Touch("App/bin/Ns.App.dll");

        Assert.Equal(["App/bin/Ns.App.dll"], Relative(Discover()));
    }

    // A project file is untrusted input: its DTD must not define the assembly name, read a file, or expand into a bomb.
    [Theory]
    [InlineData("<!DOCTYPE Project [<!ENTITY name \"Entity\">]><Project><PropertyGroup><AssemblyName>&name;</AssemblyName></PropertyGroup></Project>")]
    [InlineData("<!DOCTYPE Project [<!ENTITY name SYSTEM \"name.txt\">]><Project><PropertyGroup><AssemblyName>&name;</AssemblyName></PropertyGroup></Project>")]
    [InlineData("<!DOCTYPE Project [<!ENTITY a \"Entity\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;\">]><Project><PropertyGroup><AssemblyName>&c;</AssemblyName></PropertyGroup></Project>")]
    public void A_project_file_dtd_is_not_processed(string project)
    {
        Touch("App/App.csproj", project);
        Touch("App/name.txt", "Entity");
        Touch("App/bin/App.dll");
        Touch("App/bin/Entity.dll");

        Assert.Equal(["App/bin/App.dll"], Relative(Discover()));
    }

    [Fact]
    public void A_project_file_with_an_unused_dtd_still_yields_its_assembly_name()
    {
        Touch("App/App.csproj", "<!DOCTYPE Project [<!ENTITY unused \"x\">]><Project><PropertyGroup><AssemblyName>My.App</AssemblyName></PropertyGroup></Project>");
        Touch("App/bin/My.App.dll");

        Assert.Equal(["App/bin/My.App.dll"], Relative(Discover()));
    }

    [Fact]
    public void A_project_without_a_bin_directory_gives_nothing()
    {
        Touch("App/App.csproj", "<Project />");

        Assert.Empty(Discover());
    }

    [Fact]
    public void A_project_file_under_a_skipped_directory_is_not_discovered()
    {
        Touch("other/bin/Inner/Inner.csproj", "<Project />");
        Touch("other/bin/Inner/bin/Inner.dll");
        Touch("node_modules/x/X.csproj", "<Project />");
        Touch("node_modules/x/bin/X.dll");

        Assert.Empty(Discover());
    }

    // Permission bits and symbolic links behave this way only on Unix; Windows needs ACLs and a privilege.
    private static void SkipOnWindows() =>
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Unix permissions and symbolic links");

    [UnsupportedOSPlatform("windows")]
    private static void WithoutAccess(string path, Action action)
    {
        File.SetUnixFileMode(path, UnixFileMode.None);
        try
        {
            action();
        }
        finally
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    [Fact]
    [UnsupportedOSPlatform("windows")]
    public void An_unreadable_directory_under_an_explicit_path_is_skipped()
    {
        SkipOnWindows();
        Touch("a.dll");
        Touch("locked/b.dll");

        WithoutAccess(temp.File("locked"), () =>
            Assert.Equal(["a.dll"], Relative(SignatureArtifactLocator.Locate(new SignatureOptions(temp.Path), temp.Path))));
    }

    [Fact]
    [UnsupportedOSPlatform("windows")]
    public void An_unreadable_directory_during_discovery_is_skipped()
    {
        SkipOnWindows();
        Touch("App/App.csproj", "<Project />");
        Touch("App/bin/App.dll");
        Touch("App/bin/locked/App.dll");
        Touch("locked/Other/Other.csproj", "<Project />");

        WithoutAccess(temp.File("App/bin/locked"), () =>
            WithoutAccess(temp.File("locked"), () =>
                Assert.Equal(["App/bin/App.dll"], Relative(Discover()))));
    }

    [Fact]
    [UnsupportedOSPlatform("windows")]
    public void An_unreadable_project_file_falls_back_to_its_file_name()
    {
        SkipOnWindows();
        var project = Touch("App/App.csproj", "<Project><PropertyGroup><AssemblyName>Other</AssemblyName></PropertyGroup></Project>");
        Touch("App/bin/App.dll");

        WithoutAccess(project, () => Assert.Equal(["App/bin/App.dll"], Relative(Discover())));
    }

    [Fact]
    public void A_symbolic_link_loop_is_not_followed()
    {
        SkipOnWindows();
        Touch("App/App.csproj", "<Project />");
        Touch("App/bin/App.dll");
        Directory.CreateSymbolicLink(temp.File("App/bin/loop"), temp.File("App/bin"));
        Directory.CreateSymbolicLink(temp.File("loop"), temp.Path);

        Assert.Equal(["App/bin/App.dll"], Relative(Discover()));
        Assert.Equal(["App/bin/App.dll"], Relative(SignatureArtifactLocator.Locate(new SignatureOptions(temp.Path), temp.Path)));
    }
}
