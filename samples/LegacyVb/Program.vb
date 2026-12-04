Imports System.Net.Http
Imports System.Security.Authentication
Imports System.Security.Cryptography
Imports System.Security.Cryptography.X509Certificates

Module Program
    Sub Main()
        Legacy.Exercise()
    End Sub
End Module

' One representative construct per rule row; each tagged line is the finding.
Friend Module Legacy
    Friend Sub Exercise()
        Using rsa As RSA = RSA.Create(2048) ' PQC001 PQC010
            Dim request = New CertificateRequest("CN=legacy", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) ' PQC002
            ' PQC003: EdDSA needs NSec or Bouncy Castle; not in this sample
            Using handler = New HttpClientHandler With {.SslProtocols = SslProtocols.Tls12} ' PQC004
                Dim digest = SHA256.HashData(New Byte(15) {}) ' PQC011
                Using ecdsa As ECDsa = ECDsa.Create(ECCurve.NamedCurves.nistP256) ' PQC012
                    Using aes As Aes = Aes.Create()
                        aes.KeySize = 128 ' PQC013
                        Using mlDsa As MLDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87) ' PQC020
                            Using mlKem As MLKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem512) ' PQC021
                                Console.WriteLine($"{request.SubjectName.Name} {digest.Length} {ecdsa.KeySize} {aes.KeySize} {handler.SslProtocols} {mlDsa.Algorithm.Name} {mlKem.Algorithm.Name}")
                            End Using
                        End Using
                    End Using
                End Using
            End Using
        End Using
    End Sub
End Module
