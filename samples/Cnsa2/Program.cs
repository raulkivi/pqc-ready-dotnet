using System.Security.Authentication;
using System.Security.Cryptography;

Cnsa2.Exercise();

internal static class Cnsa2
{
    internal static void Exercise()
    {
        // PQC001 is expected on the next two lines: RSA and ECDSA are quantum-vulnerable even at CNSA 1.0 sizes.
        using var rsa = RSA.Create(3072); // PQC001
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384); // PQC001
        var signature = rsa.SignData(new byte[16], HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1);
        using var aes = Aes.Create();
        aes.KeySize = 256;
        using var handler = new HttpClientHandler { SslProtocols = SslProtocols.Tls13 };
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);

        Console.WriteLine($"{signature.Length} {ecdsa.KeySize} {aes.KeySize} {handler.SslProtocols} {mlKem.Algorithm.Name} {mlDsa.Algorithm.Name}");
    }
}
