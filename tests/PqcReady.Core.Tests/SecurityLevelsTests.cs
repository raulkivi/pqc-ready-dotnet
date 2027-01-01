namespace PqcReady.Core.Tests;

public class SecurityLevelsTests
{
    public static TheoryData<AlgorithmUse, int?, int?> Levels() => new()
    {
        // NIST IR 8547 Table 6.
        { new AlgorithmUse("AES", KeySizeBits: 128), 128, 1 },
        { new AlgorithmUse("AES", KeySizeBits: 192), 192, 3 },
        { new AlgorithmUse("AES", KeySizeBits: 256), 256, 5 },

        // Table 8, collision columns.
        { new AlgorithmUse("SHA-2", HashOutputBits: 224), 112, 0 },
        { new AlgorithmUse("SHA-2", HashOutputBits: 256), 128, 2 },
        { new AlgorithmUse("SHA-2", HashOutputBits: 384), 192, 4 },
        { new AlgorithmUse("SHA-2", HashOutputBits: 512), 256, 5 },
        { new AlgorithmUse("SHA-3", HashOutputBits: 256), 128, 2 },
        { new AlgorithmUse("SHA-3", HashOutputBits: 512), 256, 5 },
        { new AlgorithmUse("SHA-1", HashOutputBits: 160), null, 0 },

        // Table 5 and Table 3.
        { new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-512"), 128, 1 },
        { new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-768"), 192, 3 },
        { new AlgorithmUse("ML-KEM", ParameterSet: "ML-KEM-1024"), 256, 5 },
        { new AlgorithmUse("ML-DSA", ParameterSet: "ML-DSA-44"), 128, 2 },
        { new AlgorithmUse("ML-DSA", ParameterSet: "ML-DSA-65"), 192, 3 },
        { new AlgorithmUse("ML-DSA", ParameterSet: "ML-DSA-87"), 256, 5 },
        { new AlgorithmUse("SLH-DSA", ParameterSet: "SLH-DSA-SHA2-128s"), 128, 1 },
        { new AlgorithmUse("SLH-DSA", ParameterSet: "SLH-DSA-SHAKE-192f"), 192, 3 },
        { new AlgorithmUse("SLH-DSA", ParameterSet: "SLH-DSA-SHAKE-256f"), 256, 5 },

        // Quantum-vulnerable: category 0; classical strength from SP 800-57 or the curve.
        { new AlgorithmUse("RSA", KeySizeBits: 2048), 112, 0 },
        { new AlgorithmUse("RSA", KeySizeBits: 3072), 128, 0 },
        { new AlgorithmUse("RSA", KeySizeBits: 4096), null, 0 },
        { new AlgorithmUse("RSA"), null, 0 },
        { new AlgorithmUse("DH", KeySizeBits: 2048), 112, 0 },
        { new AlgorithmUse("DH-Group-22"), null, 0 },
        { new AlgorithmUse("DH-Group-23"), 112, 0 },
        { new AlgorithmUse("DH-Group-24"), 112, 0 },
        { new AlgorithmUse("ECDSA", Curve: "P-256"), 128, 0 },
        { new AlgorithmUse("ECDH", Curve: "brainpoolP384r1"), 192, 0 },
        { new AlgorithmUse("DSA"), null, 0 },

        { new AlgorithmUse("MD5", HashOutputBits: 128), null, null },
        { new AlgorithmUse("ML-KEM"), null, null },
        { new AlgorithmUse("Foo"), null, null },
    };

    [Theory, MemberData(nameof(Levels))]
    public void Of_ReturnsCitedLevels(AlgorithmUse use, int? classical, int? quantum) =>
        Assert.Equal(new SecurityLevel(classical, quantum), SecurityLevels.Of(use));

    [Fact]
    public void EveryRow_NamesCatalogAlgorithmAndCitesTable() =>
        Assert.All(SecurityLevels.Rows, row =>
        {
            Assert.NotNull(Catalog.Find(row.Match.Algorithm));
            Assert.False(string.IsNullOrWhiteSpace(row.Citation.Table));
        });
}
