using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

Legacy.Exercise();

// One representative construct per rule row; each tagged line is the finding.
internal static class Legacy
{
    internal static void Exercise()
    {
        using var rsa = RSA.Create(2048); // PQC001 PQC010
        var request = new CertificateRequest("CN=legacy", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); // PQC002
        // PQC003: EdDSA needs NSec or Bouncy Castle; not in this sample
        using var handler = new HttpClientHandler { SslProtocols = SslProtocols.Tls12 }; // PQC004
        var digest = SHA256.HashData(new byte[16]); // PQC011
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // PQC012
        using var aes = Aes.Create(); aes.KeySize = 128; // PQC013
        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87); // PQC020
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem512); // PQC021

        Console.WriteLine($"{request.SubjectName.Name} {digest.Length} {ecdsa.KeySize} {aes.KeySize} {handler.SslProtocols} {mlDsa.Algorithm.Name} {mlKem.Algorithm.Name}");
    }
}
