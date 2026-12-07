using System.Buffers;
using System.Text;

namespace PqcReady.Tool.Reports;

/// <summary>
/// Makes text from the scanned repository (paths, certificate fields, messages) safe to print. A newline would end a
/// Markdown table row, and an escape sequence would reach the terminal, so both are replaced before any report shows them.
/// </summary>
public static class CellText
{
    // Enough to keep a value inside its cell and out of links, code spans and HTML. Emphasis characters
    // (_ and *) stay as they are: they cannot leave the cell, and file names with underscores read better unescaped.
    private static readonly SearchValues<char> MarkdownSpecials = SearchValues.Create("\\|`<[]");

    /// <summary>Every control character and Unicode line or paragraph separator becomes a space.</summary>
    public static string Plain(string text)
    {
        if (!text.Any(IsBreaking))
        {
            return text;
        }

        return string.Create(text.Length, text, (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
            {
                span[i] = IsBreaking(source[i]) ? ' ' : source[i];
            }
        });
    }

    /// <summary><see cref="Plain"/>, then a backslash before each character that Markdown would read as markup.</summary>
    public static string Markdown(string text)
    {
        var plain = Plain(text);
        if (plain.AsSpan().IndexOfAny(MarkdownSpecials) < 0)
        {
            return plain;
        }

        var escaped = new StringBuilder(plain.Length + 8);
        foreach (var c in plain)
        {
            if (MarkdownSpecials.Contains(c))
            {
                escaped.Append('\\');
            }

            escaped.Append(c);
        }

        return escaped.ToString();
    }

    private static bool IsBreaking(char c) => char.IsControl(c) || c is '\u2028' or '\u2029';
}
