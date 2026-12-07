namespace PqcReady.Tool.Analysis;

/// <summary>
/// The SHA-512 of each <c>Microsoft.NETFramework.ReferenceAssemblies.&lt;tfm&gt;</c> 1.0.3 package, base64 as the
/// nuget.org catalog's <c>packageHash</c> lists it. A download is extracted only when its bytes match.
/// </summary>
public static class ReferenceAssemblyPackageHashes
{
    // Each value is the SHA-512 of the nupkg from the flat container, cross-checked against the catalog leaf of version 1.0.3.
    public static IReadOnlyDictionary<string, string> Sha512 { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["net462"] = "HMn0QQmPYcJsVuKet9WA8IQbBweZvc7US88N39itSRqcn/1XOT/Kao1QiiykxU+vx8k7/zim11cVmKtunju4MA==",
        ["net472"] = "PvZKpFbtsxtJBi6hJyzt/iaK71qGdu9mNVpJT43+i1Wp23ym57YVuQI+BEnO/99K2pxPMEgYtz62n7yZFEgi2A==",
        ["net48"] = "XWKgyeNadNcTQaIVvQB8BrdCNrEar6fo/de1OdQRZ9HFy0jcBSaM8IV5q64ZampsSnC8AlTsACaGZUuoFw41RA==",
        ["net481"] = "7q2vMYIMeNF2TU1/z8ZStlyALlfQjPRa3eCLwTT+6ErueWvXZsKF6MkjPXU0vglvjCP/5iXxhTMPzvuWRKJ1Ew==",
    };
}
