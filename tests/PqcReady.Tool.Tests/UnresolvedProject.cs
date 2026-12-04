namespace PqcReady.Tool.Tests;

/// <summary>An SDK-style project under <c>samples/</c> (so the repository root is found) that uses a namespace and a type that do not exist.</summary>
internal sealed class UnresolvedProject : IDisposable
{
    public UnresolvedProject()
    {
        Directory = System.IO.Path.Combine(RepositoryRoot.Find(), "samples", $"unresolved-{Guid.NewGuid():N}");
        System.IO.Directory.CreateDirectory(Directory);
        ProjectPath = System.IO.Path.Combine(Directory, "Unresolved.csproj");
        File.WriteAllText(ProjectPath, """
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>net10.0</TargetFramework>
              </PropertyGroup>
            </Project>
            """);
        File.WriteAllText(System.IO.Path.Combine(Directory, "Program.cs"), """
            using Does.Not.Exist;

            var value = new UndefinedType();
            """);
    }

    public string Directory { get; }

    public string ProjectPath { get; }

    public void Dispose() => System.IO.Directory.Delete(Directory, recursive: true);
}
