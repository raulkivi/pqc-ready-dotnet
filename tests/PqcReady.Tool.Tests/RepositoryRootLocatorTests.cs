using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

public sealed class RepositoryRootLocatorTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    [Fact]
    public void Finds_the_directory_that_holds_a_git_directory()
    {
        Directory.CreateDirectory(Path.Combine(temp.Path, "repo", "src", "App"));
        Directory.CreateDirectory(Path.Combine(temp.Path, "repo", ".git"));

        Assert.Equal(Path.Combine(temp.Path, "repo"), RepositoryRootLocator.Find(Path.Combine(temp.Path, "repo", "src", "App")));
    }

    [Fact]
    public void A_git_file_marks_a_worktree_or_submodule_root()
    {
        File.WriteAllText(temp.File("wt/.git"), "gitdir: /elsewhere/.git/worktrees/wt");
        Directory.CreateDirectory(Path.Combine(temp.Path, "wt", "src"));

        Assert.Equal(Path.Combine(temp.Path, "wt"), RepositoryRootLocator.Find(Path.Combine(temp.Path, "wt", "src")));
    }

    [Fact]
    public void Returns_null_and_locate_falls_back_to_the_start_directory_outside_git()
    {
        var start = Path.Combine(temp.Path, "plain", "dir");
        Directory.CreateDirectory(start);

        Assert.Null(RepositoryRootLocator.Find(start));
        Assert.Equal(start, RepositoryRootLocator.Locate(start));
    }
}
