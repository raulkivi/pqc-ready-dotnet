using System.CommandLine;
using PqcReady.Tool.Model;

namespace PqcReady.Tool.Commands;

/// <summary>Declares pqc-ready catalog and binds its arguments; the lookup is the handler's job.</summary>
public sealed class CatalogCommand
{
    private static readonly Dictionary<string, CatalogFormat> Formats = new(StringComparer.Ordinal)
    {
        ["text"] = CatalogFormat.Text,
        ["json"] = CatalogFormat.Json,
    };

    private readonly Argument<string?> algorithm = new("algorithm")
    {
        Description = "Catalog algorithm name, for example RSA, ECDSA, SHA-2, ML-KEM, TLS. Omit to list every row.",
        Arity = ArgumentArity.ZeroOrOne,
    };

    private readonly Option<int?> keySize = new("--key-size")
    {
        Description = "Key size in bits (RSA, DH, AES).",
    };

    private readonly Option<string?> curve = new("--curve")
    {
        Description = "Named curve (ECDSA, ECDH), for example P-256.",
    };

    private readonly Option<int?> hashBits = new("--hash-bits")
    {
        Description = "Hash output size in bits (SHA-2, SHA-3).",
    };

    private readonly Option<string?> parameterSet = new("--parameter-set")
    {
        Description = "Post-quantum parameter set, for example ML-KEM-768.",
    };

    private readonly Option<string?> tls = new("--tls")
    {
        Description = "TLS protocol version, for example 1.2.",
    };

    private readonly Option<string> format = new("--format")
    {
        Description = "text (default) or json.",
        DefaultValueFactory = _ => "text",
    };

    public CatalogCommand(Func<CatalogOptions, CancellationToken, Task<int>> handler)
    {
        format.AcceptOnlyFromAmong([.. Formats.Keys]);

        Command = new Command("catalog",
            "Show the algorithm catalog: classification, policy citation and NIST IR 8547 dates, and the findings for a given parameter.")
        {
            algorithm, keySize, curve, hashBits, parameterSet, tls, format,
        };

        Command.Validators.Add(result =>
        {
            if (result.GetValue(algorithm) is null
                && (result.GetValue(keySize) is not null
                    || result.GetValue(curve) is not null
                    || result.GetValue(hashBits) is not null
                    || result.GetValue(parameterSet) is not null
                    || result.GetValue(tls) is not null))
            {
                result.AddError("A parameter option needs an algorithm name.");
            }
        });

        Command.SetAction((parseResult, cancellationToken) => handler(Bind(parseResult), cancellationToken));
    }

    public Command Command { get; }

    public CatalogOptions Bind(ParseResult parseResult) =>
        new(
            parseResult.GetValue(algorithm),
            parseResult.GetValue(keySize),
            parseResult.GetValue(curve),
            parseResult.GetValue(hashBits),
            parseResult.GetValue(parameterSet),
            parseResult.GetValue(tls),
            Formats[parseResult.GetRequiredValue(format)]);
}
