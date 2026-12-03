using System.ComponentModel;

namespace System.Runtime.CompilerServices;

// netstandard2.0 lacks this type; the compiler needs it for records and init accessors.
[EditorBrowsable(EditorBrowsableState.Never)]
internal static class IsExternalInit
{
}
