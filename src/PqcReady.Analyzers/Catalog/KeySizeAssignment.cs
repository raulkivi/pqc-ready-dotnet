using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>A <c>KeySize = n</c> assignment on a cryptography type, shared by the RSA and AES rules.</summary>
internal static class KeySizeAssignment
{
    /// <summary>Receiver type and constant size, or null when this is not a <c>KeySize</c> assignment of a readable constant.</summary>
    internal static (ITypeSymbol Receiver, int Bits)? Read(IAssignmentOperation assignment)
    {
        if (assignment.Target is not IPropertyReferenceOperation { Property.Name: "KeySize", Instance.Type: { } receiver })
        {
            return null;
        }

        return OperationMethods.IntOf(assignment.Value) is { } bits ? (receiver, bits) : null;
    }

    /// <summary>True when <paramref name="type"/> is, or derives from, the named type.</summary>
    internal static bool DerivesFrom(ITypeSymbol? type, string metadataName)
    {
        for (; type is not null; type = type.BaseType)
        {
            if (type.ToDisplayString() == metadataName)
            {
                return true;
            }
        }

        return false;
    }
}
