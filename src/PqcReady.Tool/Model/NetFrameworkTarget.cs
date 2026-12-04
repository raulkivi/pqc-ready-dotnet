namespace PqcReady.Tool.Model;

/// <summary>
/// A .NET Framework version a from-sources scan compiles against, and the reference-assembly package that holds it.
/// <paramref name="FolderName"/> is the folder under <c>build/.NETFramework/</c> in that package.
/// </summary>
public sealed record NetFrameworkTarget(string Moniker, string FolderName)
{
    public const string PackageVersion = "1.0.3";

    public static IReadOnlyList<NetFrameworkTarget> All { get; } =
    [
        new("net462", "v4.6.2"),
        new("net472", "v4.7.2"),
        new("net48", "v4.8"),
        new("net481", "v4.8.1"),
    ];

    public static NetFrameworkTarget Default => Find("net48");

    public string PackageId => "Microsoft.NETFramework.ReferenceAssemblies." + Moniker;

    public static NetFrameworkTarget Find(string moniker) => All.Single(t => t.Moniker == moniker);
}
