using Microsoft.Build.Locator;

namespace PqcReady.Tool.Analysis;

/// <summary>
/// MSBuildLocator accepts one registration per process and must run before any MSBuild type loads,
/// so every entry point calls this first.
/// </summary>
public static class MsBuildRegistration
{
    public static void EnsureRegistered()
    {
        if (!MSBuildLocator.IsRegistered)
        {
            MSBuildLocator.RegisterDefaults();
        }
    }
}
