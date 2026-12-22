using System.Collections.Concurrent;
using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;
using PqcReady.Core;

namespace PqcReady.Analyzers.Catalog;

/// <summary>
/// Key sizes that reach a key through a parameter: <c>NewKey(1024)</c> where <c>NewKey</c> calls <c>RSA.Create(bits)</c>.
/// Caller and helper may be in different files and are analyzed in any order and at the same time, so both are only
/// recorded and are joined at the end of the compilation.
/// </summary>
internal sealed class HelperKeySizes
{
    private readonly AlgorithmApiMap map;
    private readonly DiagnosticDescriptor rule;
    private readonly string algorithm;
    private readonly ConcurrentDictionary<IParameterSymbol, KeySizeParameter> helpers = new(SymbolEqualityComparer.Default);
    private readonly ConcurrentBag<(IParameterSymbol Parameter, int Bits, SyntaxNode Location)> calls = new();

    private HelperKeySizes(AlgorithmApiMap map, DiagnosticDescriptor rule, string algorithm)
    {
        this.map = map;
        this.rule = rule;
        this.algorithm = algorithm;
    }

    /// <summary>Reports <paramref name="rule"/>, which must be tagged as a compilation-end rule, for the key sizes of <paramref name="algorithm"/>.</summary>
    internal static void Register(CompilationStartAnalysisContext start, AlgorithmApiMap map, DiagnosticDescriptor rule, string algorithm)
    {
        var sizes = new HelperKeySizes(map, rule, algorithm);
        start.RegisterOperationBlockAction(sizes.RecordMethod);
        start.RegisterOperationAction(sizes.RecordLocalFunction, OperationKind.LocalFunction);
        start.RegisterOperationAction(sizes.RecordCall, OperationKind.Invocation, OperationKind.ObjectCreation);
        start.RegisterCompilationEndAction(sizes.Report);
    }

    private void RecordMethod(OperationBlockAnalysisContext context)
    {
        if (context.OwningSymbol is IMethodSymbol method && !HelperParameters.IsPrimaryConstructor(method))
        {
            RecordHelper(method, context.OperationBlocks);
        }
    }

    private void RecordLocalFunction(OperationAnalysisContext context)
    {
        if (context.Operation is ILocalFunctionOperation { Body: { } body } function)
        {
            RecordHelper(function.Symbol, ImmutableArray.Create<IOperation>(body));
        }
    }

    private void RecordHelper(IMethodSymbol method, ImmutableArray<IOperation> body)
    {
        // Most methods stop here, before their body is searched.
        if (!method.Parameters.Any(parameter => HelperParameters.DefinitionOf(parameter) is not null))
        {
            return;
        }

        var references = body.SelectMany(root => root.DescendantsAndSelf())
            .Where(operation => KeySizeParameter.SymbolOf(operation) is not null)
            .ToList();
        foreach (var parameter in method.Parameters)
        {
            if (HelperParameters.DefinitionOf(parameter) is { } definition
                && KeySizeParameter.Of(parameter, body, references, map, algorithm) is { } flow)
            {
                helpers[definition] = flow;
            }
        }
    }

    // Whether the target is a helper is not known yet, so every constant int passed to this compilation's code is kept.
    private void RecordCall(OperationAnalysisContext context)
    {
        if (!SymbolEqualityComparer.Default.Equals(OperationMethods.TargetOf(context.Operation)?.ContainingAssembly, context.Compilation.Assembly))
        {
            return;
        }

        foreach (var argument in OperationMethods.ArgumentsOf(context.Operation))
        {
            if (argument is { Parameter: { } parameter, Value: { ConstantValue: { HasValue: true, Value: int bits } } value }
                && HelperParameters.DefinitionOf(parameter) is { } definition)
            {
                // An omitted optional argument carries the default and has no text of its own, so the call is the location.
                calls.Add((definition, bits, argument.ArgumentKind == ArgumentKind.DefaultValue ? context.Operation.Syntax : value.Syntax));
            }
        }
    }

    private void Report(CompilationAnalysisContext context)
    {
        if (helpers.IsEmpty)
        {
            return;
        }

        var resolved = new Dictionary<IParameterSymbol, bool>(SymbolEqualityComparer.Default);
        foreach (var (parameter, bits, location) in calls)
        {
            if (IsKeySize(parameter, resolved))
            {
                DiagnosticFactory.ReportIfClassified(context, rule, new AlgorithmUse(algorithm, KeySizeBits: bits), location);
            }
        }
    }

    private bool IsKeySize(IParameterSymbol parameter, Dictionary<IParameterSymbol, bool> resolved)
    {
        if (resolved.TryGetValue(parameter, out var known))
        {
            return known;
        }

        // Until the forwards are resolved the answer is no, which also ends a cycle of helpers.
        resolved[parameter] = false;
        return resolved[parameter] = helpers.TryGetValue(parameter, out var flow) && flow.Forwards.All(forward => IsKeySize(forward, resolved));
    }
}
