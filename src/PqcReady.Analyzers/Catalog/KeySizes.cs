using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Key sizes that code sets outside a factory call, shared by the RSA (PQC010) and AES (PQC013) rules.</summary>
internal static class KeySizes
{
    /// <summary>The use a <see cref="ApiRole.KeyBits"/> assignment such as <c>rsa.KeySize = 2048</c> fixes; null when unknown.</summary>
    internal static AlgorithmUse? OfAssignment(IAssignmentOperation assignment, AlgorithmApiMap map) =>
        map.Find(assignment.Target, ApiRole.KeyBits) is { Algorithm: { } algorithm } && OperationMethods.IntOf(assignment.Value) is { } bits
            ? new AlgorithmUse(algorithm, KeySizeBits: bits)
            : null;
}
