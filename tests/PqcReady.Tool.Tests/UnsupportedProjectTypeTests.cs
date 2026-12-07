using PqcReady.Tool.Analysis;

namespace PqcReady.Tool.Tests;

public sealed class UnsupportedProjectTypeTests
{
    [Fact]
    public void Recognizes_the_roslyn_message_for_an_extension_without_a_language()
    {
        var recognized = UnsupportedProjectType.TryParse(
            "Cannot open project 'dock/docker-compose.dcproj' because the file extension '.dcproj' is not associated with a language.",
            out var path);

        Assert.True(recognized);
        Assert.Equal("dock/docker-compose.dcproj", path);
    }

    [Theory]
    [InlineData("Cannot open project '/a/b.csproj' because the file does not exist.")]
    [InlineData("Msbuild failed when processing the file '/a/b.csproj' with message: boom")]
    [InlineData("")]
    public void Ignores_other_messages(string message) =>
        Assert.False(UnsupportedProjectType.TryParse(message, out _));
}
