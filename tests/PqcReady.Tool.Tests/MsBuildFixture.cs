using PqcReady.Tool.Analysis;

namespace PqcReady.Tool.Tests;

/// <summary>MSBuildLocator registers once per process, so every MSBuild test shares this fixture.</summary>
public sealed class MsBuildFixture
{
    public MsBuildFixture() => MsBuildRegistration.EnsureRegistered();
}

[CollectionDefinition(Name)]
public sealed class MsBuildCollection : ICollectionFixture<MsBuildFixture>
{
    public const string Name = "MSBuild";
}
