using PqcReady.Tool.Model;

namespace PqcReady.Tool.Tests;

public sealed class RepositoryPathsTests
{
    [Theory]
    [InlineData("/repo", "/repo/src/App/Program.cs", "src/App/Program.cs")]
    [InlineData("/repo", "/repo/..hidden/File.cs", "..hidden/File.cs")]
    [InlineData("/repo", "/Linked.cs", "<external>/Linked.cs")]
    [InlineData("/repo", "/home/someone/deep/Linked.cs", "<external>/Linked.cs")]
    [InlineData("/repo", "C:\\Users\\someone\\Linked.cs", "<external>/Linked.cs")]
    [InlineData("D:\\a\\repo", "D:\\a\\repo\\samples\\Program.cs", "samples/Program.cs")]
    [InlineData("d:\\a\\repo\\", "D:\\A\\repo\\samples\\Program.cs", "samples/Program.cs")]
    [InlineData("D:\\a\\repo", "D:\\a\\repo-other\\Program.cs", "<external>/Program.cs")]
    [InlineData("/repo", "\\\\server\\share\\Linked.cs", "<external>/Linked.cs")]
    public void Paths_outside_the_repository_root_keep_only_the_file_name(string root, string path, string expected) =>
        Assert.Equal(expected, RepositoryPaths.Relative(root, path));

    [Fact]
    public void Redact_replaces_absolute_paths_in_a_message()
    {
        var message = "Project file not found: '/repo/missing/x.csproj' and '/home/someone/y.csproj'.";

        Assert.Equal(
            "Project file not found: 'missing/x.csproj' and '<external>/y.csproj'.",
            RepositoryPaths.Redact("/repo", message));
    }

    [Fact]
    public void Redact_handles_a_windows_path_in_a_message() =>
        Assert.Equal("cannot open <external>/a.csproj", RepositoryPaths.Redact("/repo", "cannot open C:\\Users\\me\\a.csproj"));
}
