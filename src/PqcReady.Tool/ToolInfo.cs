using System.Reflection;

namespace PqcReady.Tool;

public static class ToolInfo
{
    public const string Name = "pqc-ready";

    /// <summary>The package version, without the source revision the SDK appends after '+'.</summary>
    public static string Version { get; } =
        (typeof(ToolInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0")
            .Split('+')[0];
}
