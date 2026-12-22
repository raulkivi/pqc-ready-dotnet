using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace PqcReady.Analyzers.Catalog;

/// <summary>Operation helpers shared by the rules, so each reads calls, arguments and constants the same way.</summary>
internal static class OperationMethods
{
    internal static readonly OperationKind[] ApiUseKinds =
    {
        OperationKind.Invocation,
        OperationKind.ObjectCreation,
        OperationKind.PropertyReference,
        OperationKind.MethodReference,
    };

    /// <summary>The method, constructor or property an operation calls or passes as a delegate; null for other operations.</summary>
    internal static ISymbol? TargetOf(IOperation operation) => operation switch
    {
        IInvocationOperation invocation => invocation.TargetMethod,
        IObjectCreationOperation creation => creation.Constructor,
        IMethodReferenceOperation group => group.Method,
        IPropertyReferenceOperation reference => reference.Property,
        _ => null,
    };

    /// <summary>The arguments of a call or construction; empty for other operations.</summary>
    internal static ImmutableArray<IArgumentOperation> ArgumentsOf(IOperation operation) => operation switch
    {
        IInvocationOperation invocation => invocation.Arguments,
        IObjectCreationOperation creation => creation.Arguments,
        _ => ImmutableArray<IArgumentOperation>.Empty,
    };

    /// <summary>Whether the bound overload declares <paramref name="name"/>; an overload without it leaves the value to the library.</summary>
    internal static bool HasParameter(IOperation operation, string? name) =>
        TargetOf(operation) is IMethodSymbol method && method.Parameters.Any(parameter => parameter.Name == name);

    /// <summary>The argument bound to <paramref name="parameter"/>, whatever its position in source.</summary>
    internal static IArgumentOperation? ArgumentNamed(IOperation operation, string parameter) =>
        ArgumentsOf(operation).FirstOrDefault(argument => argument.Parameter?.Name == parameter);

    /// <summary>
    /// The key size argument: the one bound to <paramref name="parameter"/>, or the first <c>int</c> argument with a constant value.
    /// In the mapped APIs that first <c>int</c> is always the size (<c>RSA.Create(int)</c>, <c>new RSACng(int)</c>).
    /// </summary>
    internal static (IArgumentOperation Argument, int Bits)? KeySizeArgument(IOperation operation, string? parameter = null)
    {
        foreach (var argument in ArgumentsOf(operation))
        {
            var candidate = parameter is null
                ? argument.Parameter?.Type.SpecialType == SpecialType.System_Int32
                : argument.Parameter?.Name == parameter;
            if (candidate && IntOf(argument.Value) is { } bits)
            {
                return (argument, bits);
            }
        }

        return null;
    }

    /// <summary>The operation without the implicit and explicit conversions and parentheses around it.</summary>
    internal static IOperation? Unwrap(IOperation? operation)
    {
        while (operation is IConversionOperation or IParenthesizedOperation)
        {
            operation = operation switch
            {
                IConversionOperation conversion => conversion.Operand,
                IParenthesizedOperation parenthesized => parenthesized.Operand,
                _ => operation,
            };
        }

        return operation;
    }

    internal static int? IntOf(IOperation? operation) =>
        Unwrap(operation) is { ConstantValue: { HasValue: true, Value: int value } } ? value : null;

    internal static string? StringOf(IOperation? operation) =>
        Unwrap(operation) is { ConstantValue: { HasValue: true, Value: string value } } ? value : null;
}
