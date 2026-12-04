using PqcReady.Tool.Reports;

namespace PqcReady.Tool.Tests;

public sealed class ConsoleTableTests
{
    [Fact]
    public void Writes_a_titled_table_with_padded_columns_and_no_trailing_spaces()
    {
        var table = new Table(
            "Algorithms",
            ["Algorithm", "Classification"],
            [["RSA", "quantum-vulnerable"], ["ML-KEM", "pqc-inventory"]]);
        var writer = new StringWriter { NewLine = "\n" };

        ConsoleTable.Write(table, writer);

        Assert.Equal(
            "\nAlgorithms\n  Algorithm  Classification\n  RSA        quantum-vulnerable\n  ML-KEM     pqc-inventory\n",
            writer.ToString());
    }

    [Fact]
    public void Writes_none_found_for_an_empty_table()
    {
        var table = new Table("Keys", ["Path"], []);
        var writer = new StringWriter { NewLine = "\n" };

        ConsoleTable.Write(table, writer);

        Assert.Equal("\nKeys\n  None found.\n", writer.ToString());
    }
}
