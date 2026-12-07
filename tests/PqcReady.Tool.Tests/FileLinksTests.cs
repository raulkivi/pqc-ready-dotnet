using PqcReady.Tool.Files;

namespace PqcReady.Tool.Tests;

public sealed class FileLinksTests : IDisposable
{
    private readonly TempDirectory temp = new();

    public void Dispose() => temp.Dispose();

    // A cloud placeholder (OneDrive and similar) is a reparse point without a link target, so it is real content.
    [Theory]
    [InlineData(FileAttributes.ReparsePoint, null, false)]
    [InlineData(FileAttributes.ReparsePoint | FileAttributes.Archive, null, false)]
    [InlineData(FileAttributes.ReparsePoint, "/elsewhere", true)]
    [InlineData(FileAttributes.ReparsePoint | FileAttributes.Directory, "C:\\elsewhere", true)]
    [InlineData(FileAttributes.Normal, null, false)]
    [InlineData(FileAttributes.Directory, null, false)]
    [InlineData(FileAttributes.Normal, "/elsewhere", false)]
    public void Only_a_reparse_point_with_a_link_target_is_a_link(FileAttributes attributes, string? linkTarget, bool expected) =>
        Assert.Equal(expected, FileLinks.IsLink(attributes, linkTarget));

    [Fact]
    public void Lists_regular_entries_and_skips_and_counts_symbolic_links()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links need a privilege on Windows.");
        File.WriteAllText(temp.File("real/a.pem"), string.Empty);
        File.WriteAllText(temp.File("b.pem"), string.Empty);
        File.CreateSymbolicLink(temp.File("link.pem"), temp.File("b.pem"));
        Directory.CreateSymbolicLink(temp.File("linkdir"), temp.File("real"));
        var skipped = new SkippedLinks();

        var listing = FileLinks.List(temp.Path, skipped);

        Assert.Equal([temp.File("b.pem")], listing.Files);
        Assert.Equal([temp.File("real")], listing.Directories);
        Assert.Equal(2, skipped.Count);
    }

    [Fact]
    public void A_link_seen_twice_counts_once()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links need a privilege on Windows.");
        File.WriteAllText(temp.File("b.pem"), string.Empty);
        File.CreateSymbolicLink(temp.File("link.pem"), temp.File("b.pem"));
        var skipped = new SkippedLinks();

        FileLinks.List(temp.Path, skipped);
        FileLinks.List(temp.Path, skipped);

        Assert.Equal(1, skipped.Count);
    }

    [Fact]
    public void Listing_without_a_counter_still_skips_links()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links need a privilege on Windows.");
        File.WriteAllText(temp.File("b.pem"), string.Empty);
        File.CreateSymbolicLink(temp.File("link.pem"), temp.File("b.pem"));

        Assert.Equal([temp.File("b.pem")], FileLinks.List(temp.Path, skipped: null).Files);
    }
}
